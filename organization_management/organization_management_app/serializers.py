from rest_framework import serializers
from django.contrib.auth.hashers import make_password, check_password
from django.conf import settings
from django.utils import timezone
import jwt, datetime, requests

from .models import Organization, OrganizationAdmin, Signin


# ============================================================
# 🔗 RBAC Microservice URL (Adjust based on your environment)
# ============================================================
RBAC_SERVICE_URL = "http://127.0.0.1:8001/rbac/"


# ============================================================
# 🏢 ORGANIZATION SERIALIZER
# ============================================================
class OrganizationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Organization
        fields = [
            "organization_id",
            "name",
            "domain",
            "industry_type",
            "description",
            "email",
            "phone",
            "address",
            "state",
            "city",
            "pincode",
            "logo_url",
            "status",
            "created_by",
            "updated_by",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["organization_id", "created_at", "updated_at"]

    def create(self, validated_data):
        org = Organization.objects.create(**validated_data)
        return org


# ============================================================
# 👨‍💼 ORGANIZATION ADMIN SERIALIZER
# ============================================================
class OrganizationAdminSerializer(serializers.ModelSerializer):
    confirm_password = serializers.CharField(write_only=True)
    organization_name = serializers.CharField(source="organization.name", read_only=True)

    class Meta:
        model = OrganizationAdmin
        fields = [
            "admin_id",
            "organization",
            "organization_name",
            "role_id",
            "username",
            "email",
            "admin_phone",
            "password",
            "confirm_password",
            "profile_image",
            "status",
            "created_by",
            "updated_by",
            "created_at",
            "updated_at",
        ]
        extra_kwargs = {"password": {"write_only": True}}

    def validate(self, data):
        if data["password"] != data["confirm_password"]:
            raise serializers.ValidationError("Passwords do not match.")
        return data

    def create(self, validated_data):
        validated_data.pop("confirm_password")
        validated_data["password"] = make_password(validated_data["password"])
        admin = OrganizationAdmin.objects.create(**validated_data)

        # 🔗 Map this admin to RBAC microservice
        try:
            payload = {
                "admin_id": str(admin.admin_id),
                "email": admin.email,
                "organization_id": admin.organization.organization_id,
                "role": "organization_admin",  # Assign base role
            }
            requests.post(f"{RBAC_SERVICE_URL}register-admin/", json=payload, timeout=5)
        except Exception as e:
            print(f"[RBAC ERROR] Admin not mapped: {e}")

        return admin


# ============================================================
# 🔑 ORGANIZATION ADMIN SIGN-IN SERIALIZER
# ============================================================
class OrganizationAdminSigninSerializer(serializers.ModelSerializer):
    email = serializers.EmailField(write_only=True)
    password = serializers.CharField(write_only=True)
    jwt_token = serializers.CharField(read_only=True)
    session_id = serializers.CharField(read_only=True)
    organization_name = serializers.CharField(
        source="admin.organization.name", read_only=True
    )  # ✅ derived from admin, not direct field

    class Meta:
        model = Signin
        fields = [
            "session_id",
            "email",
            "password",
            "jwt_token",
            "organization_name",
            "ip_address",
            "user_agent",
            "device_info",
            "location",
            "login_at",
            "logout_at",
            "is_active",
        ]
        read_only_fields = [
            "session_id",
            "jwt_token",
            "login_at",
            "logout_at",
            "is_active",
        ]

    def validate(self, data):
        """Validate email, password, and admin status."""
        try:
            admin = OrganizationAdmin.objects.get(email=data["email"])
        except OrganizationAdmin.DoesNotExist:
            raise serializers.ValidationError("Invalid email or password.")

        if not check_password(data["password"], admin.password):
            raise serializers.ValidationError("Invalid email or password.")

        if admin.status != "active":
            raise serializers.ValidationError("Account is inactive or suspended.")

        data["admin"] = admin
        return data

    def create(self, validated_data):
        """Create a session and issue a JWT token."""
        admin = validated_data["admin"]
        organization = admin.organization  # ✅ derived safely

        payload = {
            "admin_id": str(admin.admin_id),
            "organization_id": str(organization.organization_id),
            "email": admin.email,
            "role": "organization_admin",
            "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=12),
        }
        token = jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")

        # ✅ Create Signin without organization
        signin = Signin.objects.create(
            admin=admin,
            jwt_token=token,
            ip_address=validated_data.get("ip_address"),
            user_agent=validated_data.get("user_agent"),
            device_info=validated_data.get("device_info"),
            location=validated_data.get("location"),
            is_active=True,
        )

        # Update admin's last login time
        admin.last_login = timezone.now()
        admin.save(update_fields=["last_login"])

        # 🔗 Sync session with RBAC service
        try:
            session_payload = {
                "admin_id": str(admin.admin_id),
                "organization_id": str(organization.organization_id),
                "session_id": signin.session_id,
                "jwt_token": token,
                "ip_address": signin.ip_address,
                "device_info": signin.device_info,
                "login_time": str(signin.login_at),
            }
            requests.post(f"{RBAC_SERVICE_URL}track-session/", json=session_payload, timeout=5)
        except Exception as e:
            print(f"[RBAC ERROR] Failed to sync session: {e}")

        return signin
