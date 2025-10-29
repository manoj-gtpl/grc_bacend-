from django.shortcuts import render
from django.conf import settings
from django.http import JsonResponse
from rest_framework.decorators import api_view
from rest_framework import status, generics
from rest_framework.response import Response
from rest_framework.permissions import AllowAny, IsAuthenticated
from django.utils import timezone
import jwt, requests

from .models import Organization, OrganizationAdmin, Signin
from .serializers import (
    OrganizationSerializer,
    OrganizationAdminSerializer,
    OrganizationAdminSigninSerializer,
)
# Create your views here.

@api_view(['POST'])
def superadmin_login(request):
    try:
        email = request.data.get("email")
        password = request.data.get("password")

        if email == settings.SUPER_ADMIN_EMAIL and password == settings.SUPER_ADMIN_PASSWORD:
            return JsonResponse({
                'status': 'success',
                'message': 'Login successful'
            }, status=200)
        else:
            # Invalid credentials → 401 Unauthorized
            return JsonResponse({
                'status': 'error',
                'message': 'Invalid credentials'
            }, status=401)

    except Exception as e:
        # Unexpected error → 500 Internal Server Error
        return JsonResponse({
            'status': 'error',
            'message': str(e)
        }, status=500)

    # Future: Integrate with authentication microservice
    
    # email = request.data.get("email")
    # password = request.data.get("password")

    # # Future: validate using another microservice
    # try:
    #     response = requests.post(
    #         "http://auth-service.internal/api/validate/",
    #         json={"email": email, "password": password},
    #         timeout=5
    #     )

    #     if response.status_code == 200:
    #         return Response(response.json(), status=status.HTTP_200_OK)
    #     else:
    #         return Response(response.json(), status=response.status_code)

    # except requests.exceptions.RequestException as e:
    #     return Response(
    #         {"status": "error", "message": f"Microservice error: {e}"},
    #         status=status.HTTP_503_SERVICE_UNAVAILABLE
    #     )


RBAC_SERVICE_URL = "http://127.0.0.1:8001/rbac/"


# ============================================================
# 🏢 ORGANIZATION REGISTRATION
# ============================================================
class OrganizationRegisterView(generics.CreateAPIView):
    queryset = Organization.objects.all()
    serializer_class = OrganizationSerializer
    permission_classes = [AllowAny]

    def create(self, request, *args, **kwargs):
        print("Organization registration request data:", request.data)

        serializer = self.get_serializer(data=request.data)
        if not serializer.is_valid():
            print("Serializer errors:", serializer.errors)
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        organization = serializer.save()

        # 🔗 Register organization in RBAC
        try:
            payload = {
                "organization_id": str(organization.organization_id),
                "name": organization.name,
                "domain": organization.domain,
            }
            # requests.post(f"{RBAC_SERVICE_URL}register-organization/", json=payload)
        except Exception as e:
            print(f"[RBAC ERROR] Organization not registered: {e}")

        return Response(
            {
                "message": "Organization created successfully.",
                "organization": serializer.data,
            },
            status=status.HTTP_201_CREATED,
        )
    
    def get(self, request, *args, **kwargs):
        organizations = Organization.objects.all()
        serializer = OrganizationSerializer(organizations, many=True)
        return Response(
            {
                "message": "Organizations fetched successfully.",
                "count": len(serializer.data),
                "organizations": serializer.data,
            },
            status=status.HTTP_200_OK,
        )



# ============================================================
# 👨‍💼 ORGANIZATION ADMIN REGISTRATION
# ============================================================
class OrganizationAdminRegisterView(generics.CreateAPIView):
    queryset = OrganizationAdmin.objects.all()
    serializer_class = OrganizationAdminSerializer
    permission_classes = [AllowAny]

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        if not serializer.is_valid():
            print("❌ Serializer errors:", serializer.errors)
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        serializer.is_valid(raise_exception=True)
        admin = serializer.save()

        # Extract role_id from request or default
        role_id = request.data.get("role_id", "organization_admin")

        # 🔗 Step 1: Optionally verify if the role exists in RBAC
        try:
            verify_resp = requests.get(f"{RBAC_SERVICE_URL}roles/search/?role_id={role_id}", timeout=5)
            if verify_resp.status_code != 200:
                print(f"[RBAC WARNING] Role '{role_id}' not found in RBAC: {verify_resp.text}")
        except Exception as e:
            print(f"[RBAC WARNING] Could not verify role from RBAC: {e}")

        # 🔗 Step 2: Map admin to RBAC
        try:
            payload = {
                "organization_id": str(admin.organization.organization_id),
                "admin_id": str(admin.admin_id),
                "username": admin.username,
                "email": admin.email,
                "role_id": role_id,
                "created_by": request.data.get("created_by", "system_admin"),
            }

            response = requests.post(f"{RBAC_SERVICE_URL}assign-role/", json=payload, timeout=5)

            if response.status_code not in [200, 201]:
                print(f"[RBAC WARNING] Role assignment failed: {response.text}")

        except Exception as e:
            print(f"[RBAC ERROR] Failed to map admin to RBAC: {e}")

        return Response(
            {
                "message": "Organization admin registered successfully and mapped to RBAC.",
                "admin": serializer.data,
            },
            status=status.HTTP_201_CREATED,
        )
    
class OrganizationAdminSigninView(generics.CreateAPIView):
    serializer_class = OrganizationAdminSigninSerializer
    permission_classes = [AllowAny]

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        signin = serializer.save()

        response_data = {
            "message": "Signin successful.",
            "session_id": signin.session_id,
            "jwt_token": signin.jwt_token,
            "organization": signin.admin.organization.name,  # ✅ safe, derived
            "admin": signin.admin.username,
        }
        return Response(response_data, status=status.HTTP_200_OK)



# ============================================================
# 🚪 ORGANIZATION ADMIN LOGOUT
# ============================================================
class OrganizationAdminLogoutView(generics.GenericAPIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, *args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")

        if not token:
            return Response({"error": "Authorization token missing."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
            admin_id = payload.get("admin_id")
        except jwt.ExpiredSignatureError:
            return Response({"error": "Token expired."}, status=status.HTTP_401_UNAUTHORIZED)
        except jwt.InvalidTokenError:
            return Response({"error": "Invalid token."}, status=status.HTTP_401_UNAUTHORIZED)

        try:
            session = Signin.objects.filter(jwt_token=token, is_active=True).first()
            if not session:
                return Response({"error": "Active session not found."}, status=status.HTTP_404_NOT_FOUND)

            session.end_session(reason="User Logout")

            # 🔗 Notify RBAC service to terminate the session
            try:
                payload = {
                    "session_id": str(session.session_id),
                    "admin_id": str(admin_id),
                    "logout_time": str(timezone.now()),
                }
                requests.post(f"{RBAC_SERVICE_URL}logout-session/", json=payload, timeout=5)
            except Exception as e:
                print(f"[RBAC ERROR] Logout sync failed: {e}")

            return Response(
                {"message": "Logout successful.", "session_id": session.session_id},
                status=status.HTTP_200_OK,
            )
        except Exception as e:
            return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


