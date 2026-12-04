from django.contrib import admin
from .models import AccessPolicy


@admin.register(AccessPolicy)
class AccessPolicyAdmin(admin.ModelAdmin):
    list_display = ('id', 'role', 'resource', 'action', 'decision', 'created_at')
    list_filter = ('role', 'action', 'decision')
    search_fields = ('role', 'resource__resource_name')
