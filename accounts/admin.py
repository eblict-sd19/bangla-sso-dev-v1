from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.forms import AdminUserCreationForm, UserChangeForm
from django.utils.html import format_html

from .models import ExternalIdentity, User


class UserAdminCreationForm(AdminUserCreationForm):
    class Meta:
        model = User
        fields = ("email",)


class UserAdminChangeForm(UserChangeForm):
    class Meta:
        model = User
        fields = "__all__"


class ExternalIdentityInline(admin.TabularInline):
    model = ExternalIdentity
    extra = 0
    fields = ("provider", "email", "subject", "created_at", "last_used_at")
    readonly_fields = fields
    can_delete = True  # deleting unlinks Google from this account

    def has_add_permission(self, request, obj=None):
        return False


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    inlines = [ExternalIdentityInline]
    add_form = UserAdminCreationForm
    form = UserAdminChangeForm
    model = User

    ordering = ("email",)
    list_display = ("email", "first_name", "last_name", "email_verified", "is_active", "is_staff")
    list_filter = ("is_active", "is_staff", "email_verified", "groups")
    search_fields = ("email", "first_name", "last_name")
    readonly_fields = ("id", "last_login", "last_login_method", "date_joined", "picture_preview")

    fieldsets = (
        (None, {"fields": ("id", "email", "password")}),
        ("Personal info", {"fields": (
            "first_name", "last_name", "email_verified", "phone_number", "address", "picture_preview",
        )}),
        ("Permissions", {"fields": ("is_active", "is_staff", "groups", "user_permissions")}),  # is_superuser follows is_staff
        ("Important dates", {"fields": ("last_login", "last_login_method", "date_joined")}),
    )

    def get_readonly_fields(self, request, obj=None):
        # Emails never change once an account exists: client apps (Kagoj) match
        # accounts by email, which is only safe if an address can't move to
        # someone else. Users and the admin dashboard can't change it either.
        fields = super().get_readonly_fields(request, obj)
        return (*fields, "email") if obj else fields

    @admin.display(description="Picture")
    def picture_preview(self, obj):
        if not obj.picture_url:
            return "-"
        return format_html('<img src="{}" alt="" style="height:64px;border-radius:50%">', obj.picture_url)

    add_fieldsets = (
        (None, {
            "classes": ("wide",),
            "fields": ("email", "usable_password", "password1", "password2"),
        }),
    )
