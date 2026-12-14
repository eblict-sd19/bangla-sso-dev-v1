from django.contrib import admin
from oauth2_provider.admin import ApplicationAdmin
from oauth2_provider.models import get_application_model

from .models import BackchannelLogoutDelivery, ClientLogoutConfig, ClientUserUpdateConfig, UserActivity, UserUpdateDelivery

Application = get_application_model()


class ClientLogoutConfigInline(admin.StackedInline):
    model = ClientLogoutConfig
    can_delete = True
    max_num = 1


class ClientUserUpdateConfigInline(admin.StackedInline):
    model = ClientUserUpdateConfig
    can_delete = True
    max_num = 1


# Re-register DOT's Application admin with our logout settings shown inline.
admin.site.unregister(Application)


@admin.register(Application)
class ApplicationWithLogoutAdmin(ApplicationAdmin):
    inlines = [ClientLogoutConfigInline, ClientUserUpdateConfigInline]


@admin.register(BackchannelLogoutDelivery)
class BackchannelLogoutDeliveryAdmin(admin.ModelAdmin):
    list_display = ("application", "subject", "status", "attempts", "next_attempt_at", "delivered_at")
    list_filter = ("status", "application")
    search_fields = ("subject",)
    readonly_fields = [f.name for f in BackchannelLogoutDelivery._meta.fields]

    def has_add_permission(self, request):
        return False


@admin.register(UserUpdateDelivery)
class UserUpdateDeliveryAdmin(admin.ModelAdmin):
    list_display = ("application", "subject", "status", "attempts", "next_attempt_at", "delivered_at")
    list_filter = ("status", "application")
    search_fields = ("subject",)
    readonly_fields = [f.name for f in UserUpdateDelivery._meta.fields]

    def has_add_permission(self, request):
        return False


@admin.register(UserActivity)
class UserActivityAdmin(admin.ModelAdmin):
    """Read-only: rows come from the services and are never edited or deleted."""

    list_display = ("occurred_at", "client_id", "sub", "method", "path", "status", "ip_address")
    list_filter = ("client_id", "method")
    search_fields = ("sub", "path")
    readonly_fields = [f.name for f in UserActivity._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
