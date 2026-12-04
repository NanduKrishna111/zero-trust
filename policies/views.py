from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
import json

from .models import AccessPolicy
from resources.models import CloudResource
from dashboard.decorators import admin_required
from .actions import (
    ALL_ACTIONS,
    ACTION_OPEN,
    ACTION_DOWNLOAD,
    ACTION_UPDATE,
    ACTION_DELETE,
    ACTION_DISPLAY_LABELS,
    normalize_action,
)
from .policy_engine import get_resource_permissions_map


@admin_required
def policy_management_view(request):
    policies = AccessPolicy.objects.select_related("resource").order_by("role", "resource__resource_name", "id")
    resources = CloudResource.objects.filter(status="Active").order_by("resource_name")

    matrix_perms = {}
    policies_by_role_resource = {}
    for p in policies:
        policies_by_role_resource.setdefault((p.role, p.resource_id), []).append(p)

    roles = ["Manager", "Employee", "Administrator"]
    for role in roles:
        for r in resources:
            r_policies = policies_by_role_resource.get((role, r.id), [])
            pmap = get_resource_permissions_map(role, r, preloaded_policies=r_policies)
            for act in ALL_ACTIONS:
                dec = pmap.get(act, "DENY")
                matrix_perms[f"{role}_{r.id}_{act}"] = dec

    return render(request, "policy_management.html", {
        "policies": policies,
        "resources": resources,
        "actions": ALL_ACTIONS,
        "action_labels": ACTION_DISPLAY_LABELS,
        "matrix_permissions_json": json.dumps(matrix_perms),
    })


@admin_required
def policy_create_view(request):
    if request.method == "POST":
        role = request.POST.get("role", "Employee")
        resource_id = request.POST.get("resource_id")
        raw_action = request.POST.get("action", ACTION_OPEN)
        action = normalize_action(raw_action)
        decision = request.POST.get("decision", "DENY")

        try:
            resource = CloudResource.objects.get(id=resource_id)
            policies = AccessPolicy.objects.filter(role__iexact=role, resource=resource)
            matching = [p for p in policies if normalize_action(p.action) == action]
            if matching:
                for p in matching:
                    p.decision = decision
                    p.save()
                messages.success(request, f"Policy updated: {role} + {resource.resource_name} + {action} = {decision}")
            else:
                AccessPolicy.objects.create(
                    role=role, resource=resource, action=action, decision=decision
                )
                messages.success(request, f"Policy created: {role} + {resource.resource_name} + {action} = {decision}")
        except CloudResource.DoesNotExist:
            messages.error(request, "Resource not found.")
    return redirect("policy_management")


@admin_required
def policy_delete_view(request, policy_id):
    if request.method == "POST":
        policy = get_object_or_404(AccessPolicy, id=policy_id)
        desc = str(policy)
        policy.delete()
        messages.success(request, f"Policy deleted: {desc}")
    return redirect("policy_management")


@admin_required
def policy_toggle_view(request):
    """Instant AJAX toggle for role + resource + action permissions."""
    from django.http import JsonResponse
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    role = request.POST.get("role", "Employee").strip()
    resource_id = request.POST.get("resource_id")
    raw_action = request.POST.get("action", ACTION_OPEN).upper().strip()
    canonical_action = normalize_action(raw_action)
    target_decision = request.POST.get("decision")

    try:
        resource = CloudResource.objects.get(id=resource_id)
    except CloudResource.DoesNotExist:
        return JsonResponse({"error": "Resource not found"}, status=404)

    all_res_policies = list(AccessPolicy.objects.filter(role__iexact=role, resource=resource).order_by('id'))
    matching = [p for p in all_res_policies if normalize_action(p.action) == canonical_action]

    if target_decision:
        new_decision = target_decision.upper()
    else:
        current_pmap = get_resource_permissions_map(role, resource, preloaded_policies=all_res_policies)
        current_decision = current_pmap.get(canonical_action, "DENY")
        new_decision = "DENY" if current_decision == "ALLOW" else "ALLOW"

    if matching:
        for p in matching:
            p.decision = new_decision
            p.action = canonical_action
            p.save()
    else:
        AccessPolicy.objects.create(
            role=role,
            resource=resource,
            action=canonical_action,
            decision=new_decision
        )

    return JsonResponse({
        "status": "success",
        "role": role,
        "resource_id": resource.id,
        "resource_name": resource.resource_name,
        "action": canonical_action,
        "raw_action": raw_action,
        "decision": new_decision,
        "message": f"{role} + {resource.resource_name} + {canonical_action} set to {new_decision}"
    })

