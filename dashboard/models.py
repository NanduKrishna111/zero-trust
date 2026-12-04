from django.db import models
from django.conf import settings
from resources.models import CloudResource, CloudEnvironment


class TeamProject(models.Model):
    name = models.CharField(max_length=150)
    description = models.TextField(blank=True, default='')
    manager = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='managed_projects'
    )
    members = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        related_name='assigned_projects',
        blank=True
    )
    resources = models.ManyToManyField(
        CloudResource,
        related_name='assigned_projects',
        blank=True
    )
    status = models.CharField(max_length=20, default='Active')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = 'dashboard_teamproject'
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.name} (Manager: {self.manager.email})"


from policies.actions import ACTION_CHOICES, ACTION_OPEN, normalize_action


class AccessRequest(models.Model):
    STATUS_CHOICES = [
        ('Pending', 'Pending'),
        ('Approved', 'Approved'),
        ('Rejected', 'Rejected'),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='access_requests'
    )
    cloud_environment = models.ForeignKey(
        CloudEnvironment,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='access_requests'
    )
    resource = models.ForeignKey(
        CloudResource,
        on_delete=models.CASCADE,
        related_name='access_requests'
    )
    action = models.CharField(max_length=20, choices=ACTION_CHOICES, default=ACTION_OPEN)
    business_reason = models.TextField()
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='Pending')
    reviewer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='reviewed_access_requests'
    )
    reviewer_notes = models.TextField(blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = 'dashboard_accessrequest'
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.user.email} -> {self.resource.resource_name} [{self.action}]: {self.status}"
