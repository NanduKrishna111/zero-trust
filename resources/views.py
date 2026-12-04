import os
from pathlib import Path
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse, FileResponse, HttpResponseForbidden, Http404
from django.core.exceptions import ValidationError
from django.db.models import Count

from .models import CloudResource, CloudEnvironment
from policies.models import AccessPolicy
from policies.policy_engine import evaluate_resource_access
from policies.actions import (
    ACTION_OPEN,
    ACTION_DOWNLOAD,
    ACTION_UPDATE,
    ACTION_DELETE,
    ALL_ACTIONS,
    normalize_action,
)
from dashboard.decorators import admin_required, get_context
from . import storage


# =======================================================================
# 1. CLOUD ENVIRONMENT MANAGEMENT (Administrator Only)
# =======================================================================

@admin_required
def cloud_environment_list_view(request):
    """
    Administrator interface to list and manage simulated cloud environments.
    """
    environments = CloudEnvironment.objects.annotate(
        resource_count=Count('resources')
    ).order_by('id')
    return render(request, "cloud_environments.html", {
        "environments": environments,
        "providers": CloudEnvironment.PROVIDER_CHOICES,
    })


@admin_required
def cloud_environment_create_view(request):
    """
    Administrator action to create a new simulated cloud environment.
    """
    if request.method == "POST":
        name = request.POST.get("name", "").strip()
        provider = request.POST.get("provider", "AWS").strip()
        description = request.POST.get("description", "").strip()
        status = request.POST.get("status", "Active").strip()

        if not name:
            messages.error(request, "Cloud environment name is required.")
        elif CloudEnvironment.objects.filter(name__iexact=name).exists():
            messages.error(request, f"Cloud environment '{name}' already exists.")
        else:
            env = CloudEnvironment.objects.create(
                name=name,
                provider=provider,
                description=description,
                status=status if status in ["Active", "Inactive"] else "Active",
            )
            # Ensure isolated storage directory exists
            storage.get_environment_storage_dir(env)
            messages.success(request, f"Simulated cloud environment '{env.name}' ({env.provider}) created successfully.")

    return redirect("cloud_environment_list")


@admin_required
def cloud_environment_edit_view(request, env_id):
    """
    Administrator view to edit simulated cloud environment metadata.
    """
    env = get_object_or_404(CloudEnvironment, id=env_id)

    if request.method == "POST":
        name = request.POST.get("name", "").strip()
        provider = request.POST.get("provider", env.provider).strip()
        description = request.POST.get("description", "").strip()
        status = request.POST.get("status", env.status).strip()

        if not name:
            messages.error(request, "Environment name cannot be empty.")
        elif CloudEnvironment.objects.filter(name__iexact=name).exclude(id=env.id).exists():
            messages.error(request, f"Another environment with name '{name}' already exists.")
        else:
            env.name = name
            env.provider = provider
            env.description = description
            env.status = status if status in ["Active", "Inactive"] else "Active"
            env.save()
            # Ensure folder exists
            storage.get_environment_storage_dir(env)
            messages.success(request, f"Cloud environment '{env.name}' updated successfully.")
            return redirect("cloud_environment_list")

    return render(request, "cloud_environments.html", {
        "edit_env": env,
        "environments": CloudEnvironment.objects.annotate(resource_count=Count('resources')).order_by('id'),
        "providers": CloudEnvironment.PROVIDER_CHOICES,
    })


@admin_required
def cloud_environment_toggle_status_view(request, env_id):
    """
    Administrator action to activate or deactivate a simulated cloud environment.
    """
    if request.method == "POST":
        env = get_object_or_404(CloudEnvironment, id=env_id)
        env.status = "Inactive" if env.status == "Active" else "Active"
        env.save()
        messages.success(request, f"Cloud environment '{env.name}' status set to {env.status}.")
    return redirect("cloud_environment_list")


# =======================================================================
# 2. CLOUD RESOURCE MANAGEMENT (Administrator Only)
# =======================================================================

@admin_required
def resource_management_view(request):
    """
    Administrator interface to manage cloud resources across simulated clouds.
    """
    resources = CloudResource.objects.select_related("cloud_environment").prefetch_related("access_policies").all().order_by("id")
    environments = CloudEnvironment.objects.filter(status="Active").order_by("name")
    all_environments = CloudEnvironment.objects.all().order_by("name")

    return render(request, "resource_management.html", {
        "resources": resources,
        "environments": environments,
        "all_environments": all_environments,
    })


@admin_required
def resource_create_view(request):
    """
    Administrator endpoint to create a resource with optional TXT, CSV, or PDF upload.
    Validates file type, size, safe storage paths, and isolated environment routing.
    """
    if request.method == "POST":
        name = request.POST.get("resource_name", "").strip()
        rtype = request.POST.get("resource_type", "Application")
        sensitivity = request.POST.get("sensitivity", "Medium")
        env_id = request.POST.get("cloud_environment")
        description = request.POST.get("description", "").strip()
        status = request.POST.get("status", "Active")
        uploaded_file = request.FILES.get("resource_file")

        if not name:
            messages.error(request, "Resource name is required.")
            return redirect("resource_management")

        if CloudResource.objects.filter(resource_name__iexact=name).exists():
            messages.error(request, f"Resource '{name}' already exists.")
            return redirect("resource_management")

        cloud_env = None
        if env_id:
            try:
                cloud_env = CloudEnvironment.objects.get(id=env_id)
            except CloudEnvironment.DoesNotExist:
                messages.error(request, "Selected cloud environment not found.")
                return redirect("resource_management")

        file_path = ""
        original_filename = ""
        file_size = 0
        mime_type = ""

        # Process file upload if provided
        if uploaded_file:
            if not cloud_env:
                messages.error(request, "Please select an active cloud environment when uploading a resource file.")
                return redirect("resource_management")
            try:
                file_path, original_filename, file_size, mime_type = storage.save_resource_file(
                    cloud_environment=cloud_env,
                    uploaded_file=uploaded_file
                )
            except (ValidationError, PermissionError) as e:
                messages.error(request, f"File upload rejected: {str(e)}")
                return redirect("resource_management")
            except Exception as e:
                messages.error(request, f"Error saving file: {str(e)}")
                return redirect("resource_management")

        # Determine path representation
        provider_slug = cloud_env.provider.lower() if cloud_env else "general"
        virtual_path = file_path or f"/simulated_clouds/{provider_slug}/{rtype.lower()}s/{name.lower().replace(' ', '_')}"

        CloudResource.objects.create(
            resource_name=name,
            resource_type=rtype,
            cloud_environment=cloud_env,
            description=description,
            sensitivity=sensitivity,
            status=status if status in ["Active", "Inactive"] else "Active",
            resource_path=virtual_path,
            original_filename=original_filename,
            file_path=file_path,
            file_size=file_size,
            mime_type=mime_type,
        )
        messages.success(request, f"Cloud Resource '{name}' created successfully in {cloud_env.name if cloud_env else 'Unassigned'}.")

    return redirect("resource_management")


@admin_required
def resource_edit_view(request, resource_id):
    """
    Administrator endpoint to edit resource metadata or update uploaded files.
    """
    resource = get_object_or_404(CloudResource, id=resource_id)
    environments = CloudEnvironment.objects.all().order_by("name")

    if request.method == "POST":
        name = request.POST.get("resource_name", "").strip()
        rtype = request.POST.get("resource_type", resource.resource_type)
        sensitivity = request.POST.get("sensitivity", resource.sensitivity)
        env_id = request.POST.get("cloud_environment")
        description = request.POST.get("description", "").strip()
        status = request.POST.get("status", resource.status)
        uploaded_file = request.FILES.get("resource_file")

        if not name:
            messages.error(request, "Resource name is required.")
            return redirect("resource_management")

        if CloudResource.objects.filter(resource_name__iexact=name).exclude(id=resource.id).exists():
            messages.error(request, f"Resource name '{name}' is already used by another resource.")
            return redirect("resource_management")

        cloud_env = None
        if env_id:
            try:
                cloud_env = CloudEnvironment.objects.get(id=env_id)
            except CloudEnvironment.DoesNotExist:
                pass

        resource.resource_name = name
        resource.resource_type = rtype
        resource.sensitivity = sensitivity
        resource.cloud_environment = cloud_env
        resource.description = description
        resource.status = status if status in ["Active", "Inactive"] else "Active"

        # Handle file replacement if provided
        if uploaded_file:
            if not cloud_env:
                messages.error(request, "Please select a cloud environment for the uploaded file.")
                return redirect("resource_management")
            try:
                # Remove previous file if exists
                if resource.file_path:
                    storage.delete_resource_file(resource.file_path, resource.cloud_environment)

                file_path, original_filename, file_size, mime_type = storage.save_resource_file(
                    cloud_environment=cloud_env,
                    uploaded_file=uploaded_file
                )
                resource.file_path = file_path
                resource.resource_path = file_path
                resource.original_filename = original_filename
                resource.file_size = file_size
                resource.mime_type = mime_type
            except (ValidationError, PermissionError) as e:
                messages.error(request, f"File replacement rejected: {str(e)}")
                return redirect("resource_management")

        resource.save()
        messages.success(request, f"Resource '{resource.resource_name}' updated successfully.")
        return redirect("resource_management")

    return render(request, "resource_management.html", {
        "edit_resource": resource,
        "resources": CloudResource.objects.select_related("cloud_environment").all().order_by("id"),
        "environments": environments,
        "all_environments": environments,
    })


@admin_required
def resource_delete_view(request, resource_id):
    """
    Administrator endpoint to safely delete a cloud resource and its isolated local file.
    """
    if request.method == "POST":
        resource = get_object_or_404(CloudResource, id=resource_id)
        name = resource.resource_name

        # Safely remove local file from disk
        if resource.file_path:
            storage.delete_resource_file(resource.file_path, resource.cloud_environment)

        resource.delete()
        messages.success(request, f"Resource '{name}' and its storage assets were safely removed.")

    return redirect("resource_management")


# =======================================================================
# 3. ZERO TRUST PROTECTED ACCESS ENDPOINTS (Enforce PDP on all actions)
# =======================================================================

@login_required(login_url="login")
def resource_access_view(request, resource_id):
    """
    JSON API endpoint for requesting access to a specific CloudResource.
    URL: /resource/<resource_id>/access/
    Evaluates policy, risk score, active status of resource and cloud environment.
    """
    if request.method not in ["GET", "POST"]:
        return JsonResponse({"error": "Method not allowed"}, status=405)

    resource = get_object_or_404(CloudResource.objects.select_related("cloud_environment"), pk=resource_id)
    raw_action = request.POST.get("action") or request.GET.get("action") or ACTION_OPEN
    action = normalize_action(raw_action)

    context = get_context(request)
    decision, reason, risk_score = evaluate_resource_access(
        user=request.user,
        resource=resource,
        action=action,
        context=context
    )

    ml_res = context.get("ml_result") or {}
    ml_label = ml_res.get("label", "UNAVAILABLE")
    ml_attack_prob = round(float(ml_res.get("p_attack")), 4) if (ml_res and ml_res.get("p_attack") is not None) else None
    ml_source = ml_res.get("source", "measured")

    status_code = 200 if decision == "ALLOW" else 403
    return JsonResponse({
        "status": decision,
        "decision": decision,
        "label": ml_label,
        "p_attack": ml_attack_prob,
        "source": ml_source,
        "attack_probability": ml_attack_prob,
        "prediction": ml_label,
        "resource_id": resource.id,
        "resource_name": resource.resource_name,
        "resource_type": resource.resource_type,
        "cloud_environment": resource.cloud_environment.name if resource.cloud_environment else "Unassigned",
        "resource_path": resource.resource_path if decision == "ALLOW" else None,
        "action": action,
        "reason": reason,
        "risk_score": risk_score,
        "has_file": bool(resource.file_path),
    }, status=status_code)


@login_required(login_url="login")
def resource_download_view(request, resource_id):
    """
    Zero Trust protected download endpoint.
    URL: /resource/<resource_id>/download/
    Evaluates DOWNLOAD action against PDP. Serves file strictly through Django FileResponse.
    No direct file URLs are accessible by unauthorized clients.
    """
    resource = get_object_or_404(CloudResource.objects.select_related("cloud_environment"), pk=resource_id)
    context = get_context(request)

    decision, reason, risk_score = evaluate_resource_access(
        user=request.user,
        resource=resource,
        action=ACTION_DOWNLOAD,
        context=context
    )

    if decision != "ALLOW":
        return JsonResponse({
            "status": "DENY",
            "decision": "DENY",
            "reason": reason,
            "risk_score": risk_score,
            "resource_name": resource.resource_name,
            "action": ACTION_DOWNLOAD
        }, status=403)

    # Authorized: Retrieve protected file safely
    if resource.file_path:
        try:
            abs_path = storage.resolve_absolute_file_path(resource.file_path, resource.cloud_environment)
            if not abs_path or not abs_path.is_file():
                return JsonResponse({"error": "Stored file asset could not be located on disk."}, status=404)

            filename = resource.original_filename or abs_path.name
            response = FileResponse(open(abs_path, 'rb'), as_attachment=True, filename=filename)
            if resource.mime_type:
                response['Content-Type'] = resource.mime_type
            return response
        except PermissionError:
            return JsonResponse({"error": "Path traversal security error."}, status=400)
        except Exception as e:
            return JsonResponse({"error": f"Error streaming resource: {str(e)}"}, status=500)
    else:
        # Virtual simulation payload for resources without binary attachment
        from django.http import HttpResponse
        simulated_data = (
            f"--- ZERO TRUST SIMULATED RESOURCE DUMP ---\n"
            f"Resource: {resource.resource_name}\n"
            f"Type: {resource.resource_type}\n"
            f"Cloud Provider: {resource.cloud_environment.provider if resource.cloud_environment else 'Local'}\n"
            f"Environment: {resource.cloud_environment.name if resource.cloud_environment else 'Default'}\n"
            f"Sensitivity: {resource.sensitivity}\n"
            f"Internal Path: {resource.resource_path}\n"
            f"Authorized User: {request.user.email}\n"
            f"Role: {request.user.normalized_role}\n"
            f"Timestamp: {context.get('time')}:00 UTC\n"
            f"-----------------------------------------\n"
            f"{resource.description or 'Simulated cloud resource verified and ready.'}\n"
        )
        safe_dl_name = f"{resource.resource_name.lower().replace(' ', '_')}_export.txt"
        response = HttpResponse(simulated_data, content_type="text/plain; charset=utf-8")
        response['Content-Disposition'] = f'attachment; filename="{safe_dl_name}"'
        return response


@login_required(login_url="login")
def resource_read_content_view(request, resource_id):
    """
    Zero Trust protected content open/view endpoint.
    URL: /resource/<resource_id>/view/ (and /resource/<resource_id>/open/)
    Evaluates OPEN action against PDP and returns safe content preview.
    """
    resource = get_object_or_404(CloudResource.objects.select_related("cloud_environment"), pk=resource_id)
    context = get_context(request)

    decision, reason, risk_score = evaluate_resource_access(
        user=request.user,
        resource=resource,
        action=ACTION_OPEN,
        context=context
    )

    if decision != "ALLOW":
        return JsonResponse({
            "status": "DENY",
            "decision": "DENY",
            "reason": reason,
            "risk_score": risk_score,
            "resource_name": resource.resource_name,
            "action": ACTION_OPEN
        }, status=403)

    # Read content preview safely
    content_preview = ""
    is_binary = False
    if resource.file_path:
        try:
            abs_path = storage.resolve_absolute_file_path(resource.file_path, resource.cloud_environment)
            if abs_path and abs_path.is_file():
                if resource.original_filename.lower().endswith('.pdf'):
                    content_preview = f"[Simulated Cloud PDF Document: {resource.original_filename} ({abs_path.stat().st_size} bytes). Use Download action to retrieve binary contents.]"
                    is_binary = True
                else:
                    with open(abs_path, 'r', encoding='utf-8', errors='replace') as f:
                        content_preview = f.read(5000)  # limit preview
        except Exception as e:
            content_preview = f"[Error reading file: {str(e)}]"
    else:
        content_preview = resource.description or f"Simulated {resource.resource_type} running at {resource.resource_path}."

    return JsonResponse({
        "status": "ALLOW",
        "decision": "ALLOW",
        "resource_id": resource.id,
        "resource_name": resource.resource_name,
        "resource_type": resource.resource_type,
        "cloud_environment": resource.cloud_environment.name if resource.cloud_environment else "Unassigned",
        "sensitivity": resource.sensitivity,
        "description": resource.description,
        "original_filename": resource.original_filename,
        "file_size": resource.file_size,
        "is_binary": is_binary,
        "content_preview": content_preview,
        "reason": reason,
        "risk_score": risk_score,
        "action": ACTION_OPEN,
    })


@login_required(login_url="login")
def resource_update_view(request, resource_id):
    """
    Zero Trust protected update endpoint.
    URL: /resource/<resource_id>/update/
    Evaluates UPDATE action against PDP.
    """
    if request.method != "POST":
        return JsonResponse({"error": "POST method required"}, status=405)

    resource = get_object_or_404(CloudResource.objects.select_related("cloud_environment"), pk=resource_id)
    context = get_context(request)

    decision, reason, risk_score = evaluate_resource_access(
        user=request.user,
        resource=resource,
        action=ACTION_UPDATE,
        context=context
    )

    if decision != "ALLOW":
        return JsonResponse({
            "status": "DENY",
            "decision": "DENY",
            "reason": reason,
            "risk_score": risk_score,
            "resource_name": resource.resource_name,
            "action": ACTION_UPDATE
        }, status=403)

    # Perform permitted update on description / metadata
    new_desc = request.POST.get("description", "").strip()
    if new_desc:
        resource.description = new_desc
        resource.save(update_fields=['description', 'updated_at'])

    return JsonResponse({
        "status": "ALLOW",
        "decision": "ALLOW",
        "message": f"Resource '{resource.resource_name}' updated successfully.",
        "resource_id": resource.id,
        "description": resource.description,
        "reason": reason,
        "risk_score": risk_score,
        "action": ACTION_UPDATE,
    })


@login_required(login_url="login")
def resource_delete_action_view(request, resource_id):
    """
    Zero Trust protected delete endpoint.
    URL: /resource/<resource_id>/delete/
    Evaluates DELETE action against PDP.
    """
    if request.method not in ["POST", "DELETE"]:
        return JsonResponse({"error": "POST or DELETE method required"}, status=405)

    resource = get_object_or_404(CloudResource.objects.select_related("cloud_environment"), pk=resource_id)
    context = get_context(request)

    decision, reason, risk_score = evaluate_resource_access(
        user=request.user,
        resource=resource,
        action=ACTION_DELETE,
        context=context
    )

    if decision != "ALLOW":
        return JsonResponse({
            "status": "DENY",
            "decision": "DENY",
            "reason": reason,
            "risk_score": risk_score,
            "resource_name": resource.resource_name,
            "action": ACTION_DELETE
        }, status=403)

    name = resource.resource_name
    if resource.file_path:
        storage.delete_resource_file(resource.file_path, resource.cloud_environment)
    resource.delete()

    return JsonResponse({
        "status": "ALLOW",
        "decision": "ALLOW",
        "message": f"Resource '{name}' deleted successfully.",
        "resource_name": name,
        "reason": reason,
        "risk_score": risk_score,
        "action": ACTION_DELETE,
    })

