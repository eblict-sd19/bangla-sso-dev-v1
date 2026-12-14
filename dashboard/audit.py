from .models import AuditLog


def record(request, action, target_user, changes=None):
    """Write one audit-log row for an admin action."""
    AuditLog.objects.create(
        actor=request.user,
        actor_email=request.user.email,
        action=action,
        target_user=target_user,
        target_email=target_user.email,
        changes=changes or {},
        ip_address=request.META.get("REMOTE_ADDR"),
    )


def record_service(request, action, application, changes=None):
    """Audit-log row for an admin action on a client service (OIDC application)."""
    AuditLog.objects.create(
        actor=request.user,
        actor_email=request.user.email,
        action=action,
        target_label=application.name,
        changes=changes or {},
        ip_address=request.META.get("REMOTE_ADDR"),
    )
