# Zero Trust Architecture — Project Progress Note

## 1. Stack

| Layer | Technology |
|---|---|
| Backend Framework | Django (Python) |
| Database | MySQL (`zero_trust_db`) |
| MySQL Driver | PyMySQL |
| Language | Python 3.11 |

---

## 2. Architecture & Clean Modular Structure

The codebase is structured into modular domain-driven apps:

```text
zero_trust/
├── manage.py
├── backend/ (config)       # Settings, root URLs, WSGI/ASGI
├── accounts/               # Custom User model, UserForm, Admin
├── resources/              # CloudResource model, CRUD, access endpoint (/resource/<id>/access/)
├── policies/               # AccessPolicy model, policy_engine.py, risk_engine.py, tests.py
├── monitoring/             # AccessLog, SecurityAlert models, alerts.py, audit logs view
├── dashboard/              # Auth (login/logout/MFA), role-based dashboards, decorators
├── simulated_cloud/        # Simulated physical storage directories
├── templates/              # Role-based dashboards & auth templates
└── static/                 # Static assets
```

---

## 3. Completed Cleanups

- **Legacy `security` app retired**: Redundant duplicate migrations, empty shims, and unused files (`context.py`, `context_utils.py`, `utils.py`, `location.py`, `mfa.py`) removed.
- **Engines centralized**:
  - `policies/policy_engine.py`: Full Zero Trust Policy Decision Point (PDP).
  - `policies/risk_engine.py`: Full continuous rule-based risk evaluation & trust penalty engine.
- **Dead accounts files deleted**:
  - `accounts/policy_engine.py` (obsolete 12-line stub) removed.
  - `accounts/risk_engine.py` (obsolete 26-line stub) removed.
  - `accounts/views.py` (unrouted dead view) removed.
- **Admin registrations updated**: Models cleanly registered in their respective `resources/admin.py`, `policies/admin.py`, and `monitoring/admin.py`.
- **Forms created**: `accounts/forms.py` created for user management.
- **Alert helpers created**: `monitoring/alerts.py` created for reusable alert dispatching.
- **8 PDF-Defined Cloud Resources & Policies Populated**:
  - Inserted and mapped across AWS East, Azure Central, and GCP West (`Employee Portal`, `Project Portal`, `Customer Database`, `Project Database`, `Company Documents`, `Project Documents`, `Financial Reports`, `Project Reports`).
  - Access policies configured with full matrix (Employee, Manager, Administrator × READ, DOWNLOAD, UPDATE, DELETE).
- **Employee Role Specification (Requirements 4.1 - 4.6 & Restrictions) Completed**:
  - `4.1 Dashboard`: Assigned projects, available resources, pending requests count, personal Trust Score, security notifications.
  - `4.2 View Cloud Resources`: Cross-cloud browser (AWS, Azure, GCP), tiers (Accessible, Read-Only, Restricted), available actions.
  - `4.3 Access Resources`: Zero-Trust Policy Decision Point (PDP) modal evaluation with content preview on ALLOW and denial reason on DENY.
  - `4.4 Request Additional Access`: Select restricted resource and action, submit business justification, track approvals/rejections.
  - `4.5 View Access History`: Filter permitted vs denied, denial reasons, contextual metadata.
  - `4.6 Security Status`: Personal Trust Score gauge (0-100), health assessment, security notifications, scoring framework rules.
  - `Employee Restrictions`: Strict access enforcement (all admin and manager endpoints blocked and redirected).
- **14+ unit tests passed**: `dashboard.tests.EmployeeRoleSpecificationTestCase` and core suite run with 100% OK.
- **System checks clean**: `python manage.py check` passes with 0 issues.
- **Django development server**: Running active on `http://127.0.0.1:8000/`.
