from django.db import models
from resources.models import CloudResource
from .actions import ACTION_CHOICES, ACTION_OPEN, normalize_action


class AccessPolicy(models.Model):
    ROLE_CHOICES = [
        ('Administrator', 'Administrator'),
        ('Manager', 'Manager'),
        ('Employee', 'Employee'),
    ]

    DECISION_CHOICES = [
        ('ALLOW', 'ALLOW'),
        ('DENY', 'DENY'),
    ]

    role = models.CharField(max_length=50, choices=ROLE_CHOICES)
    resource = models.ForeignKey(
        CloudResource,
        on_delete=models.CASCADE,
        related_name='access_policies'
    )
    action = models.CharField(max_length=20, choices=ACTION_CHOICES, default=ACTION_OPEN)
    decision = models.CharField(max_length=20, choices=DECISION_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'security_accesspolicy'  # keeps existing MySQL table
        unique_together = ('role', 'resource', 'action')

    def __str__(self):
        return f"{self.role} + {self.resource.resource_name} + {self.action} = {self.decision}"

    @property
    def canonical_action(self):
        return normalize_action(self.action)

