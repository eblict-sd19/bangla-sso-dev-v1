from django.conf import settings
from django.db import models


class AuditLog(models.Model):
    """Who did what to whom, from the admin dashboard. Rows are never edited or deleted."""

    class Action(models.TextChoices):
        USER_UPDATED = "user.updated", "User updated"
        USER_FORCE_LOGOUT = "user.force_logout", "User force-logged out"
        USER_UNLOCKED = "user.unlocked", "User unlocked"
        USER_PASSWORD_RESET_SENT = "user.password_reset_sent", "Password reset email sent"
        USER_PASSWORD_SET = "user.password_set", "Password set by admin"
        SERVICE_REGISTERED = "service.registered", "Service registered"
        SERVICE_UPDATED = "service.updated", "Service updated"
        SERVICE_SECRET_ROTATED = "service.secret_rotated", "Service secret rotated"

    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    actor_email = models.EmailField()  # kept even if the actor account is deleted later
    action = models.CharField(max_length=50, choices=Action.choices)
    target_user = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    target_email = models.EmailField(blank=True)
    target_label = models.CharField(max_length=255, blank=True)  # what was acted on when it isn't a user (a service's name)
    changes = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.actor_email} {self.action} {self.target_email}"
