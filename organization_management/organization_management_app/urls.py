from django.urls import path
from .views import (
    superadmin_login,
    OrganizationRegisterView,
    OrganizationAdminRegisterView,
    OrganizationAdminSigninView,
    OrganizationAdminLogoutView,
)


urlpatterns = [
    # 🧑‍💻 Super Admin
    path("superadmin/login/", superadmin_login, name="superadmin-login"),

    # 🏢 Organization
    path("organization/register/", OrganizationRegisterView.as_view(), name="organization-register"),

    # 👨‍💼 Organization Admin
    path("organization-admin/register/", OrganizationAdminRegisterView.as_view(), name="organization-admin-register"),
    path("organization-admin/signin/", OrganizationAdminSigninView.as_view(), name="organization-admin-signin"),
    path("organization-admin/logout/", OrganizationAdminLogoutView.as_view(), name="organization-admin-logout"),
]
