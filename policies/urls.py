from django.urls import path
from . import views

urlpatterns = [
    path("policies/", views.policy_management_view, name="policy_management"),
    path("policies/create/", views.policy_create_view, name="policy_create"),
    path("policies/toggle/", views.policy_toggle_view, name="policy_toggle"),
    path("policies/<int:policy_id>/delete/", views.policy_delete_view, name="policy_delete"),
]
