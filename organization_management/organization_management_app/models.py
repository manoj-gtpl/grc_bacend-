from django.db import models
import string
import random
from datetime import datetime
from django.utils import timezone
from django.contrib.auth.hashers import make_password

# ---------- Helper functions for ID generation ----------
from django.db import models
from django.utils import timezone
import uuid

def generate_session_id():
    """Generate a unique session ID"""
    return f"SESS-{uuid.uuid4().hex[:12].upper()}"


def generate_organization_id():
    """Generate 10-char Organization ID: TRVS + 2 letters + 2 digits"""
    while True:
        letters = ''.join(random.choices(string.ascii_uppercase, k=2))
        digits = f"{random.randint(0, 99):02d}"
        org_id = f"TRVS{letters}{digits}"
        if not Organization.objects.filter(organization_id=org_id).exists():
            return org_id

def generate_admin_id():
    """Generate 10-char Admin ID: TRV + YYMM + 3 random digits"""
    now = datetime.now()
    date_part = now.strftime("%y%m")  # YYMM
    while True:
        random_digits = f"{random.randint(0, 999):03d}"
        admin_id = f"TRV{date_part}{random_digits}"
        if not OrganizationAdmin.objects.filter(admin_id=admin_id).exists():
            return admin_id

# ---------- Organization Model ----------

class Organization(models.Model):
    STATUS_CHOICES = (
        ("active", "Active"),
        ("inactive", "Inactive"),
        ("suspended", "Suspended"),
    )

    organization_id = models.CharField(
        max_length=10,
        primary_key=True,
        default=generate_organization_id,
        editable=False,
        unique=True
    )
    name = models.CharField(max_length=255, unique=True)
    domain = models.CharField(max_length=255, unique=True)
    industry_type = models.CharField(max_length=255)
    description = models.TextField(blank=True, null=True)
    email = models.EmailField(max_length=255, unique=True, db_index=True)
    phone = models.CharField(max_length=15, unique=True)
    address = models.TextField(blank=True, null=True)
    state = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)
    pincode = models.CharField(max_length=10, blank=True, null=True)

    logo_url = models.URLField(max_length=500, blank=True, null=True)  # Organization logo/profile

    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default="active")

    # Governance fields
    created_by = models.CharField(max_length=150, blank=True, null=True)
    updated_by = models.CharField(max_length=150, blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    # Soft delete for compliance
    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(blank=True, null=True)

    def __str__(self):
        return self.name

    class Meta:
        db_table = 'organizations'
        managed = True
        verbose_name = "Organization"
        verbose_name_plural = "Organizations"

# ---------- Organization Admin Model ----------

class OrganizationAdmin(models.Model):
    STATUS_CHOICES = (
        ("active", "Active"),
        ("inactive", "Inactive"),
        ("suspended", "Suspended"),
    )

    admin_id = models.CharField(
        max_length=10,
        primary_key=True,
        default=generate_admin_id,
        editable=False,
        unique=True
    )
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="admins")
    role_id = models.CharField(max_length=20, blank=True, null=True)  # FK to RBAC role_id
    username = models.CharField(max_length=150, unique=True)
    email = models.EmailField(max_length=255, unique=True, db_index=True)
    admin_phone = models.CharField(max_length=15, unique=True)
    password = models.CharField(max_length=255)  # Hashed password

    profile_image = models.URLField(max_length=500, blank=True, null=True)  # Admin profile picture

    last_login = models.DateTimeField(blank=True, null=True)
    last_password_change = models.DateTimeField(blank=True, null=True)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default="active")

    # Governance fields
    created_by = models.CharField(max_length=150, blank=True, null=True)
    updated_by = models.CharField(max_length=150, blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    # Soft delete for auditability
    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(blank=True, null=True)

    def save(self, *args, **kwargs):
        # Hash password if not already hashed
        if self.password and not self.password.startswith('pbkdf2_'):
            self.password = make_password(self.password)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.username} ({self.organization.name})"

    class Meta:
        db_table = 'organization_admins'
        managed = True
        verbose_name = "Organization Admin"
        verbose_name_plural = "Organization Admins"


class Signin(models.Model):
    """
    Tracks secure login sessions for organization admins
    Includes device, IP, and token details for GRC/audit purposes.
    """

    session_id = models.CharField(
        max_length=50,
        primary_key=True,
        default=generate_session_id,
        editable=False,
        unique=True
    )

    # Link to your admin account
    admin = models.ForeignKey(
        'OrganizationAdmin',
        on_delete=models.CASCADE,
        related_name="sessions"
    )

   

    jwt_token = models.TextField(unique=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True, null=True)
    device_info = models.CharField(max_length=200, blank=True, null=True)
    location = models.CharField(max_length=200, blank=True, null=True)

    login_at = models.DateTimeField(auto_now_add=True)
    logout_at = models.DateTimeField(blank=True, null=True)
    last_activity = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(blank=True, null=True)

    is_active = models.BooleanField(default=True)
    terminated_reason = models.CharField(max_length=255, blank=True, null=True)

    # Governance fields
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "organization_admin_signins"
        verbose_name = "Admin Sign-in Session"
        verbose_name_plural = "Admin Sign-in Sessions"
        indexes = [
            models.Index(fields=["admin", "is_active"]),
            models.Index(fields=["jwt_token"]),
        ]

    def __str__(self):
        return f"{self.admin.username} - {self.session_id} ({'Active' if self.is_active else 'Inactive'})"

    # ---------- Session Management Helpers ----------

    def end_session(self, reason="User Logout"):
        """Terminate the session gracefully"""
        self.is_active = False
        self.logout_at = timezone.now()
        self.terminated_reason = reason
        self.save(update_fields=["is_active", "logout_at", "terminated_reason"])

    def refresh_activity(self):
        """Update last activity timestamp for ongoing sessions"""
        self.last_activity = timezone.now()
        self.save(update_fields=["last_activity"])

    def is_expired(self):
        """Check if session is past expiry"""
        if not self.expires_at:
            return False
        return timezone.now() >= self.expires_at

    def mark_expired(self):
        """Mark session as expired"""
        self.is_active = False
        self.terminated_reason = "Session Expired"
        self.logout_at = timezone.now()
        self.save(update_fields=["is_active", "logout_at", "terminated_reason"])
