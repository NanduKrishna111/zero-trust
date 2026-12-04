from django.urls import path
from . import views

urlpatterns = [
    # Cloud Environment Management (Administrator only)
    path("cloud-environments/", views.cloud_environment_list_view, name="cloud_environment_list"),
    path("cloud-environments/create/", views.cloud_environment_create_view, name="cloud_environment_create"),
    path("cloud-environments/<int:env_id>/edit/", views.cloud_environment_edit_view, name="cloud_environment_edit"),
    path("cloud-environments/<int:env_id>/toggle/", views.cloud_environment_toggle_status_view, name="cloud_environment_toggle"),

    # Cloud Resource Management (Administrator only)
    path("resources/", views.resource_management_view, name="resource_management"),
    path("resources/create/", views.resource_create_view, name="resource_create"),
    path("resources/<int:resource_id>/edit/", views.resource_edit_view, name="resource_edit"),
    path("resources/<int:resource_id>/delete/", views.resource_delete_view, name="resource_delete"),

    # Zero Trust JSON Access Endpoints (Policy + Risk enforced on each action)
    path("resource/<int:resource_id>/access/", views.resource_access_view, name="resource_access"),
    path("resource/<int:resource_id>/open/", views.resource_read_content_view, name="resource_open"),
    path("resource/<int:resource_id>/view/", views.resource_read_content_view, name="resource_view"),
    path("resource/<int:resource_id>/download/", views.resource_download_view, name="resource_download"),
    path("resource/<int:resource_id>/update/", views.resource_update_view, name="resource_update"),
    path("resource/<int:resource_id>/delete/", views.resource_delete_action_view, name="resource_delete_action"),
]
