import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone
from oauth2_provider.settings import oauth2_settings


class ClientLogoutConfig(models.Model):
    """Per-client settings that django-oauth-toolkit's Application model doesn't have."""

    application = models.OneToOneField(
        oauth2_settings.APPLICATION_MODEL,
        on_delete=models.CASCADE,
        related_name="logout_config",
    )
    backchannel_logout_uri = models.URLField(
        max_length=500,
        help_text="Server-to-server URL that receives OIDC back-channel logout tokens.",
    )

    def __str__(self):
        return f"Logout config for {self.application}"


class BackchannelLogoutDelivery(models.Model):
    """Outbox row: one logout notification to one client app, retried until delivered."""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        DELIVERED = "delivered", "Delivered"
        FAILED = "failed", "Failed"

    application = models.ForeignKey(oauth2_settings.APPLICATION_MODEL, on_delete=models.CASCADE)
    subject = models.CharField(max_length=255, help_text="The user's OIDC 'sub' value.")
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(default=timezone.now)
    last_error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    delivered_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["status", "next_attempt_at"])]
        verbose_name_plural = "back-channel logout deliveries"

    def __str__(self):
        return f"{self.application} / {self.subject} ({self.status})"


class ClientUserUpdateConfig(models.Model):
    """Where a client app wants to hear about changes to a user's shared identity."""

    application = models.OneToOneField(
        oauth2_settings.APPLICATION_MODEL,
        on_delete=models.CASCADE,
        related_name="user_update_config",
    )
    user_update_uri = models.URLField(
        max_length=500,
        help_text="Server-to-server URL that receives a signed user-update token when a user's "
                  "email or name changes (clients/user_updates.py).",
    )

    def __str__(self):
        return f"User-update config for {self.application}"


class UserUpdateDelivery(models.Model):
    """Outbox row: tell one client app that one user's identity changed, retried until delivered.
    The token is built when it is sent, so it always carries the user's current values."""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        DELIVERED = "delivered", "Delivered"
        FAILED = "failed", "Failed"

    application = models.ForeignKey(oauth2_settings.APPLICATION_MODEL, on_delete=models.CASCADE)
    subject = models.CharField(max_length=255, help_text="The user's OIDC 'sub' value.")
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(default=timezone.now)
    last_error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    delivered_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["status", "next_attempt_at"])]
        verbose_name_plural = "user update deliveries"

    def __str__(self):
        return f"{self.application} / {self.subject} ({self.status})"


class UserActivity(models.Model):
    """
    One API call a signed-in user made to a client service, reported by that service
    (POST /api/clients/activity/). Rows are never edited or deleted.
    """

    # UUIDv7: time-ordered, so new rows go to the end of the index like 1, 2, 3 would,
    # but the id doesn't reveal how many rows there are and can't be guessed.
    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    application = models.ForeignKey(
        oauth2_settings.APPLICATION_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
    )
    # Kept if the service is deleted later.
    client_id = models.CharField(max_length=100)
    service_name = models.CharField(max_length=255)
    # The service's own id for this call: a retried report is stored once.
    event_id = models.UUIDField()
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
    )
    sub = models.UUIDField(help_text="The user's id (the access token's sub). Kept if the user is deleted.")
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    method = models.CharField(max_length=10)
    path = models.CharField(max_length=500)
    status = models.PositiveSmallIntegerField()
    occurred_at = models.DateTimeField(help_text="When the service handled the call.")
    received_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-occurred_at", "-id"]
        constraints = [
            models.UniqueConstraint(fields=["client_id", "event_id"], name="unique_activity_event_per_client"),
        ]
        indexes = [
            models.Index(fields=["-occurred_at"], name="activity_time_idx"),
            models.Index(fields=["sub", "-occurred_at"], name="activity_user_time_idx"),
            models.Index(fields=["client_id", "-occurred_at"], name="activity_client_time_idx"),
        ]
        verbose_name_plural = "user activity"

    def __str__(self):
        return f"{self.sub} {self.method} {self.path} ({self.status}) via {self.client_id}"
