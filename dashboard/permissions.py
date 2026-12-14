from rest_framework.permissions import BasePermission


def is_admin(user):
    """Staff = admin. is_staff and is_superuser are always equal (see accounts.User.save)."""
    return bool(user and user.is_active and user.is_staff)


class IsAdmin(BasePermission):
    def has_permission(self, request, view):
        return is_admin(request.user)


class NotSelf(BasePermission):
    """Admins can't act on their own account (e.g. deactivate or force-logout themselves)."""

    message = "You can't perform this action on your own account."

    def has_object_permission(self, request, view, obj):
        return obj.pk != request.user.pk
