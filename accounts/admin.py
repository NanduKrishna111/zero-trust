from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from .models import User

@admin.register(User)
class UserAdmin(BaseUserAdmin):
    list_display = ('id', 'email', 'role', 'is_superuser', 'is_blocked', 'trust_score', 'last_risk_score')
    list_filter = ('role', 'is_superuser', 'is_blocked')
    search_fields = ('email', 'fullname')
    ordering = ('id',)
    fieldsets = (
        (None, {'fields': ('email', 'password')}),
        ('Personal info', {'fields': ('fullname', 'phone', 'address', 'profile')}),
        ('Permissions & Roles', {'fields': ('role', 'is_active', 'is_staff', 'is_superuser', 'is_blocked')}),
        ('Zero Trust Risk Metrics', {'fields': ('trust_score', 'last_risk_score', 'failed_attempts')}),
    )
    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': ('email', 'password', 'role'),
        }),
    )

