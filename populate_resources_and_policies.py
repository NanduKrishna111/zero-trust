import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'backend.settings')
django.setup()

from resources.models import CloudResource, CloudEnvironment
from policies.models import AccessPolicy
from policies.actions import (
    ALL_ACTIONS,
    ACTION_OPEN,
    ACTION_DOWNLOAD,
    ACTION_UPDATE,
    ACTION_DELETE,
)
from accounts.models import User
from dashboard.models import TeamProject

def populate():
    print("Populating Cloud Environments and 8 PDF Resources...")
    
    # Environments
    aws_env, _ = CloudEnvironment.objects.get_or_create(
        name="AWS East",
        defaults={"provider": "AWS", "description": "Amazon Web Services US-East Simulation", "status": "Active"}
    )
    azure_env, _ = CloudEnvironment.objects.get_or_create(
        name="Azure Central",
        defaults={"provider": "Azure", "description": "Microsoft Azure Central Simulation", "status": "Active"}
    )
    gcp_env, _ = CloudEnvironment.objects.get_or_create(
        name="GCP West",
        defaults={"provider": "GCP", "description": "Google Cloud Platform West Simulation", "status": "Active"}
    )

    # 8 PDF Simulated Resources Definition
    resources_spec = [
        {
            "name": "Employee Portal",
            "type": "Application",
            "env": aws_env,
            "path": "simulated_cloud/applications/employee_portal/info.txt",
            "desc": "Simulated Cloud Application: Employee Self-Service & Directory Portal",
            "sensitivity": "Medium",
            "employee_allowed": [ACTION_OPEN],
            "manager_allowed": [ACTION_OPEN, ACTION_DOWNLOAD],
        },
        {
            "name": "Project Portal",
            "type": "Application",
            "env": gcp_env,
            "path": "simulated_cloud/applications/project_portal/info.txt",
            "desc": "Simulated Cloud Application: Collaborative Project Management Portal",
            "sensitivity": "Medium",
            "employee_allowed": [ACTION_OPEN, ACTION_UPDATE],
            "manager_allowed": [ACTION_OPEN, ACTION_DOWNLOAD, ACTION_UPDATE],
        },
        {
            "name": "Customer Database",
            "type": "Database",
            "env": azure_env,
            "path": "simulated_cloud/databases/customer_database/info.txt",
            "desc": "Simulated Cloud Database: Enterprise Customer PII & Transaction Database",
            "sensitivity": "Critical",
            "employee_allowed": [],  # Restricted
            "manager_allowed": [ACTION_OPEN],
        },
        {
            "name": "Project Database",
            "type": "Database",
            "env": aws_env,
            "path": "simulated_cloud/databases/project_database/info.txt",
            "desc": "Simulated Cloud Database: Project Task & Milestone Tracking Database",
            "sensitivity": "High",
            "employee_allowed": [ACTION_OPEN],  # Open-Only
            "manager_allowed": [ACTION_OPEN, ACTION_DOWNLOAD, ACTION_UPDATE],
        },
        {
            "name": "Company Documents",
            "type": "Document",
            "env": aws_env,
            "path": "simulated_cloud/documents/company_documents/info.txt",
            "desc": "Simulated Cloud Document: Corporate Policy & Compliance Guidelines",
            "sensitivity": "Low",
            "employee_allowed": [ACTION_OPEN, ACTION_DOWNLOAD],  # Accessible
            "manager_allowed": [ACTION_OPEN, ACTION_DOWNLOAD],
        },
        {
            "name": "Project Documents",
            "type": "Document",
            "env": gcp_env,
            "path": "simulated_cloud/documents/project_documents/info.txt",
            "desc": "Simulated Cloud Document: Technical Architecture & Project Specifications",
            "sensitivity": "Medium",
            "employee_allowed": [ACTION_OPEN, ACTION_DOWNLOAD],  # Accessible
            "manager_allowed": [ACTION_OPEN, ACTION_DOWNLOAD, ACTION_UPDATE],
        },
        {
            "name": "Financial Reports",
            "type": "Report",
            "env": azure_env,
            "path": "simulated_cloud/reports/financial_reports/info.txt",
            "desc": "Simulated Cloud Report: Confidential Corporate Financial & Audit Reports",
            "sensitivity": "Critical",
            "employee_allowed": [],  # Restricted
            "manager_allowed": [ACTION_OPEN, ACTION_DOWNLOAD],
        },
        {
            "name": "Project Reports",
            "type": "Report",
            "env": gcp_env,
            "path": "simulated_cloud/reports/project_reports/info.txt",
            "desc": "Simulated Cloud Report: Sprint Velocity & Deliverables Progress Report",
            "sensitivity": "High",
            "employee_allowed": [ACTION_OPEN],  # Open-Only
            "manager_allowed": [ACTION_OPEN, ACTION_DOWNLOAD],
        },
    ]

    all_actions = ALL_ACTIONS

    created_or_updated = []
    for spec in resources_spec:
        res, created = CloudResource.objects.get_or_create(
            resource_name=spec["name"],
            defaults={
                "cloud_environment": spec["env"],
                "resource_type": spec["type"],
                "resource_path": spec["path"],
                "file_path": spec["path"],
                "original_filename": os.path.basename(spec["path"]),
                "description": spec["desc"],
                "sensitivity": spec["sensitivity"],
                "status": "Active"
            }
        )
        if not created:
            res.cloud_environment = spec["env"]
            res.resource_type = spec["type"]
            res.resource_path = spec["path"]
            res.file_path = spec["path"]
            res.original_filename = os.path.basename(spec["path"])
            res.description = spec["desc"]
            res.sensitivity = spec["sensitivity"]
            res.status = "Active"
            res.save()
        created_or_updated.append(res)

        # Policies for Administrator (ALLOW all)
        for act in all_actions:
            AccessPolicy.objects.update_or_create(
                role="Administrator",
                resource=res,
                action=act,
                defaults={"decision": "ALLOW"}
            )

        # Policies for Manager
        for act in all_actions:
            dec = "ALLOW" if act in spec["manager_allowed"] else "DENY"
            AccessPolicy.objects.update_or_create(
                role="Manager",
                resource=res,
                action=act,
                defaults={"decision": dec}
            )

        # Policies for Employee
        for act in all_actions:
            dec = "ALLOW" if act in spec["employee_allowed"] else "DENY"
            AccessPolicy.objects.update_or_create(
                role="Employee",
                resource=res,
                action=act,
                defaults={"decision": dec}
            )

    print(f"Verified/Populated {len(created_or_updated)} Cloud Resources with policies.")

    # Assign resources to sample project so Employee has visible assigned projects
    employee = User.objects.filter(role__iexact="Employee").first()
    manager = User.objects.filter(role__iexact="Manager").first()
    if employee and manager:
        proj, _ = TeamProject.objects.get_or_create(
            name="Cloud Modernization Taskforce",
            manager=manager,
            defaults={
                "description": "Cross-cloud infrastructure migration and Zero Trust integration initiative.",
                "status": "Active"
            }
        )
        proj.members.add(employee)
        # Add accessible and read-only project resources
        portal_res = CloudResource.objects.filter(resource_name="Project Portal").first()
        doc_res = CloudResource.objects.filter(resource_name="Project Documents").first()
        rep_res = CloudResource.objects.filter(resource_name="Project Reports").first()
        if portal_res:
            proj.resources.add(portal_res)
        if doc_res:
            proj.resources.add(doc_res)
        if rep_res:
            proj.resources.add(rep_res)
        print(f"Assigned project '{proj.name}' to employee {employee.email}")

if __name__ == '__main__':
    populate()
