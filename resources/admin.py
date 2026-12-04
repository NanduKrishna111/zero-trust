from django.contrib import admin
from .models import CloudResource, CloudEnvironment


@admin.register(CloudEnvironment)
class CloudEnvironmentAdmin(admin.ModelAdmin):
    list_display = ('id', 'name', 'provider', 'status', 'created_at', 'updated_at')
    list_filter = ('provider', 'status')
    search_fields = ('name', 'description')


@admin.register(CloudResource)
class CloudResourceAdmin(admin.ModelAdmin):
    list_display = ('id', 'resource_name', 'cloud_environment', 'resource_type', 'sensitivity', 'status', 'original_filename', 'created_at')
    list_filter = ('resource_type', 'sensitivity', 'status', 'cloud_environment__provider')
    search_fields = ('resource_name', 'resource_path', 'original_filename')
    raw_id_fields = ('cloud_environment',)
