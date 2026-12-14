from axes.models import AccessAttempt
from django.conf import settings
from django.utils import timezone


def active_lockouts():
    """axes rows (one per email + IP) that are locked out right now."""
    return AccessAttempt.objects.filter(
        failures_since_start__gte=settings.AXES_FAILURE_LIMIT,
        attempt_time__gte=timezone.now() - settings.AXES_COOLOFF_TIME,
    )


def is_locked_out(user):
    return active_lockouts().filter(username=user.email).exists()
