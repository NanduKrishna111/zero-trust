from django.db import models


class CloudEnvironment(models.Model):
    PROVIDER_CHOICES = [
        ('AWS', 'Amazon Web Services (AWS)'),
        ('Azure', 'Microsoft Azure'),
        ('GCP', 'Google Cloud Platform (GCP)'),
    ]

    STATUS_CHOICES = [
        ('Active', 'Active'),
        ('Inactive', 'Inactive'),
    ]

    name = models.CharField(max_length=100, unique=True)
    provider = models.CharField(max_length=20, choices=PROVIDER_CHOICES)
    description = models.TextField(blank=True, default='')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='Active')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = 'security_cloudenvironment'
        ordering = ['id']

    def __str__(self):
        return f"{self.name} ({self.provider}) - {self.status}"


class CloudResource(models.Model):
    RESOURCE_TYPES = [
        ('Application', 'Application'),
        ('Database', 'Database'),
        ('Storage', 'Storage'),
        ('Document', 'Document'),
        ('Report', 'Report'),
    ]

    SENSITIVITY_LEVELS = [
        ('Low', 'Low'),
        ('Medium', 'Medium'),
        ('High', 'High'),
        ('Critical', 'Critical'),
    ]

    STATUS_CHOICES = [
        ('Active', 'Active'),
        ('Inactive', 'Inactive'),
    ]

    cloud_environment = models.ForeignKey(
        CloudEnvironment,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='resources'
    )
    resource_name = models.CharField(max_length=150, unique=True)
    resource_type = models.CharField(max_length=50, choices=RESOURCE_TYPES)
    resource_path = models.CharField(max_length=255)
    description = models.TextField(blank=True, default='')
    sensitivity = models.CharField(max_length=20, choices=SENSITIVITY_LEVELS, default='Medium')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='Active')
    original_filename = models.CharField(max_length=255, blank=True, default='')
    file_path = models.CharField(max_length=500, blank=True, default='')
    file_size = models.BigIntegerField(default=0)
    mime_type = models.CharField(max_length=100, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = 'security_cloudresource'  # keeps existing MySQL table

    def __str__(self):
        env_name = self.cloud_environment.name if self.cloud_environment else "Unassigned"
        return f"{self.resource_name} [{env_name}] ({self.resource_type} - {self.sensitivity})"

