# app.py
import streamlit as st
from pymongo import MongoClient
from datetime import datetime
import uuid
import hashlib
import os
import binascii

# -------------------------
# Expected secrets structure
# -------------------------
# Add the following keys in Streamlit secrets or ~/.streamlit/secrets.toml:
# [mongo]
# uri = "your_mongodb_uri"
# db  = "psu_portal_db"
# users_collection = "employees"
# templates_collection = "doc_templates"
# documents_collection = "employee_documents"

# -------------------------
# Helpers: DB & Security
# -------------------------
def get_db():
    conf = st.secrets["mongo"]
    client = MongoClient(conf["uri"])
    db = client[conf["db"]]
    return db

def hash_password(password: str, salt: bytes = None) -> dict:
    """Return dict {salt, hash} with PBKDF2-HMAC-SHA256"""
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return {"salt": binascii.hexlify(salt).decode(), "hash": binascii.hexlify(dk).decode()}

def verify_password(stored: dict, provided_password: str) -> bool:
    try:
        salt = binascii.unhexlify(stored["salt"])
        expected_hash = stored["hash"]
        test_hash = hash_password(provided_password, salt)["hash"]
        return test_hash == expected_hash
    except Exception:
        return False

def ensure_default_admin(db):
    """If no users exist, create a default admin (change password after first login)."""
    users_col = db[st.secrets["mongo"].get("users_collection", "employees")]
    if users_col.count_documents({}) == 0:
        pw = hash_password("admin123")  # default password; change immediately
        admin_doc = {
            "record_id": str(uuid.uuid4()),
            "username": "admin",
            "employee_id": "ADMIN-000",
            "name": "Default Admin",
            "password": pw,
            "role": "admin",
            "created_at": datetime.utcnow(),
            "last_login": None,
        }
        users_col.insert_one(admin_doc)

# -------------------------
# Auth / Pages
# -------------------------
def login_page(db):
    st.title("PSU — Staff Portal (Login)")
    st.write("Choose Admin or Employee login. Use credentials created by Admin.")
    role_choice = st.radio("Login as", ("Employee", "Admin"), horizontal=True)

    username = st.text_input("Username")
    password = st.text_input("Password", type="password")

    if st.button("Login"):
        users_col = db[st.secrets["mongo"].get("users_collection", "employees")]
        user = users_col.find_one({"username": username})
        if not user:
            st.error("Unknown username.")
            return None
        if verify_password(user["password"], password):
            # update last_login
            users_col.update_one({"_id": user["_id"]}, {"$set": {"last_login": datetime.utcnow()}})
            st.success("Login successful.")
            # store minimal info in session
            st.session_state["user"] = {
                "username": user["username"],
                "role": user["role"],
                "name": user.get("name"),
                "employee_id": user.get("employee_id"),
            }
            return st.session_state["user"]
        else:
            st.error("Incorrect password.")
            return None

    st.markdown("---")
    st.info("If this is a fresh setup, a default admin exists with username `admin` and password `admin123`. Change it immediately.")

    return None

# -------------------------
# Admin Panel
# -------------------------
def admin_panel(db, current_user):
    st.header("Admin Dashboard")
    users_col = db[st.secrets["mongo"].get("users_collection", "employees")]
    templates_col = db[st.secrets["mongo"].get("templates_collection", "doc_templates")]
    docs_col = db[st.secrets["mongo"].get("documents_collection", "employee_documents")]

    st.subheader("Create Employee")
    with st.form("create_employee", clear_on_submit=True):
        employee_id = st.text_input("Employee ID", value=f"EMP-{uuid.uuid4().hex[:6].upper()}")
        name = st.text_input("Full name")
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        role = st.selectbox("Role", ["user", "admin"])
        submitted = st.form_submit_button("Create Employee")
    if submitted:
        if users_col.find_one({"username": username}):
            st.error("Username already exists.")
        else:
            pw = hash_password(password)
            doc = {
                "record_id": str(uuid.uuid4()),
                "employee_id": employee_id,
                "name": name,
                "username": username,
                "password": pw,
                "role": role,
                "created_by": current_user["username"],
                "created_at": datetime.utcnow(),
                "last_login": None,
            }
            users_col.insert_one(doc)
            st.success(f"Employee `{username}` created.")

    st.markdown("---")
    st.subheader("Create Document Template")
    with st.form("create_template", clear_on_submit=True):
        title = st.text_input("Document title")
        doc_type = st.selectbox("Document type", ["PDF", "Image", "Text", "Form", "Other"])
        template_notes = st.text_area("Notes / instructions (optional)")
        created = st.form_submit_button("Create Template")
    if created:
        templates_col.insert_one({
            "template_id": str(uuid.uuid4()),
            "title": title,
            "type": doc_type,
            "notes": template_notes,
            "created_by": current_user["username"],
            "created_at": datetime.utcnow(),
        })
        st.success("Template created.")

    st.markdown("---")
    st.subheader("Assign Template to Employee (create a document instance)")
    # fetch lists
    templates = list(templates_col.find({}))
    employees = list(users_col.find({}, {"username": 1, "name": 1}))
    if templates and employees:
        t_map = {t["template_id"]: t for t in templates}
        emp_map = {e["username"]: e for e in employees}
        col1, col2 = st.columns(2)
        with st.form("assign_form"):
            sel_emp = col1.selectbox("Employee", options=[e["username"] for e in employees], format_func=lambda u: f"{u} — {emp_map[u].get('name','')}")
            sel_template = col2.selectbox("Template", options=[t["template_id"] for t in templates], format_func=lambda tid: f"{t_map[tid]['title']} ({t_map[tid]['type']})")
            assign_btn = st.form_submit_button("Assign")
        if assign_btn:
            template = t_map[sel_template]
            emp = emp_map[sel_emp]
            doc_instance = {
                "doc_id": str(uuid.uuid4()),
                "template_id": template["template_id"],
                "title": template["title"],
                "type": template["type"],
                "employee_username": emp["username"],
                "employee_id": emp.get("employee_id"),
                "content": "",  # empty until employee fills
                "status": "assigned",
                "notes": template.get("notes", ""),
                "created_at": datetime.utcnow(),
                "last_updated": None,
                "created_by": current_user["username"],
            }
            docs_col.insert_one(doc_instance)
            st.success(f"Assigned `{template['title']}` to `{emp['username']}`.")

    else:
        st.info("Create at least one employee and one template to assign documents.")

    st.markdown("---")
    st.subheader("Manage employees & templates")
    # Show employees
    st.write("**Employees**")
    emp_rows = list(users_col.find({}, {"password": 0}).sort("created_at", -1))
    for r in emp_rows:
        cols = st.columns([1, 3, 2, 1])
        cols[0].write(r.get("employee_id"))
        cols[1].write(f"**{r.get('name')}**  \nUser: `{r.get('username')}`  \nRole: {r.get('role')}")
        cols[2].write(f"Created: {r.get('created_at')}")
        if cols[3].button(f"Delete {r.get('username')}", key=f"del_user_{r.get('username')}"):
            users_col.delete_one({"_id": r["_id"]})
            st.success(f"Deleted {r.get('username')}")
            st.experimental_rerun()

    st.write("**Templates**")
    template_rows = list(templates_col.find({}).sort("created_at", -1))
    for t in template_rows:
        cols = st.columns([3, 1])
        cols[0].write(f"**{t.get('title')}** — {t.get('type')}  \n{t.get('notes','')}")
        if cols[1].button(f"Delete template {t.get('template_id')}", key=f"del_temp_{t.get('template_id')}"):
            templates_col.delete_one({"_id": t["_id"]})
            st.success("Template deleted.")
            st.experimental_rerun()

    st.markdown("---")
    st.subheader("Documents (all)")
    docs_rows = list(dbsafe(docs_col).find({}).sort("created_at", -1).limit(50))
    # Show simple list
    for d in docs_rows:
        with st.expander(f"{d.get('title')} → {d.get('employee_username')} (status: {d.get('status')})"):
            st.write(f"- Type: {d.get('type')}")
            st.write(f"- Assigned: {d.get('created_at')}")
            st.write(f"- Last updated: {d.get('last_updated')}")
            st.write(f"- Notes: {d.get('notes')}")
            if st.button(f"Delete doc {d.get('doc_id')}", key=f"del_doc_{d.get('doc_id')}"):
                docs_col.delete_one({"_id": d["_id"]})
                st.success("Document deleted.")
                st.experimental_rerun()

# small helper to avoid errors if collection is None in presentation
def dbsafe(col):
    return col if col is not None else []

# -------------------------
# Employee Panel
# -------------------------
def employee_panel(db, current_user):
    st.header("Employee Dashboard")
    st.write(f"Welcome, **{current_user.get('name') or current_user['username']}**")
    docs_col = db[st.secrets["mongo"].get("documents_collection", "employee_documents")]

    st.subheader("Your Documents")
    user_docs = list(docs_col.find({"employee_username": current_user["username"]}).sort("created_at", -1))
    if not user_docs:
        st.info("No documents assigned yet. Please contact admin.")
        return

    for d in user_docs:
        with st.expander(f"{d.get('title')} — status: {d.get('status')}", expanded=False):
            st.write(f"Type: {d.get('type')}")
            st.write(f"Notes: {d.get('notes')}")
            # show editable content area
            content = st.text_area(f"Contents / Description", value=d.get("content", ""), key=f"content_{d.get('doc_id')}", height=150)
            col1, col2 = st.columns([1,1])
            if col1.button("Update", key=f"update_{d.get('doc_id')}"):
                # update the document in DB
                docs_col.update_one({"doc_id": d["doc_id"]}, {"$set": {
                    "content": content,
                    "status": "updated",
                    "last_updated": datetime.utcnow()
                }})
                st.success("Document successfully updated.")
            if col2.button("Mark as Completed", key=f"complete_{d.get('doc_id')}"):
                docs_col.update_one({"doc_id": d["doc_id"]}, {"$set": {
                    "status": "completed",
                    "last_updated": datetime.utcnow()
                }})
                st.success("Document marked as completed.")

    st.markdown("---")
    st.subheader("Activity / Recent changes")
    recent = list(docs_col.find({"employee_username": current_user["username"]}).sort("last_updated", -1).limit(10))
    if recent:
        for r in recent:
            st.write(f"- {r.get('title')}: {r.get('status')} (last_updated: {r.get('last_updated')})")

# -------------------------
# App main
# -------------------------
def main():
    st.set_page_config(page_title="PSU Employee Docs Portal", layout="wide")
    st.sidebar.title("Navigation")

    # Connect to DB
    try:
        db = get_db()
    except Exception as e:
        st.sidebar.error("Cannot connect to MongoDB. Check streamlit secrets.")
        st.stop()

    # ensure at least one admin exists
    ensure_default_admin(db)

    if "user" not in st.session_state:
        st.session_state["user"] = None

    if st.session_state["user"] is None:
        page = st.sidebar.radio("Start", ["Login", "About"])
        if page == "Login":
            login_page(db)
        else:
            st.title("About — PSU Employee Docs Portal")
            st.markdown("""
This portal:
- Admins create employees and document templates.
- Admins assign templates to employees.
- Employees log in, edit assigned documents and click **Update** to save.
- Uses MongoDB via `st.secrets["mongo"]`.
            """)
    else:
        user = st.session_state["user"]
        st.sidebar.write(f"Signed in as **{user['username']}** ({user['role']})")
        if st.sidebar.button("Logout"):
            st.session_state.pop("user", None)
            st.experimental_rerun()

        if user["role"] == "admin":
            admin_panel(db, user)
        else:
            employee_panel(db, user)

if __name__ == "__main__":
    main()
