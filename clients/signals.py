"""Queue user-update notifications when a user's shared identity changes, however it
was saved (profile page, admin dashboard, Django admin). QuerySet.update() bypasses this."""
from django.db import transaction
from django.db.models.signals import post_save, pre_save
from django.dispatch import receiver

from accounts.models import User

from .user_updates import SHARED_FIELDS, notify_user_updated


def _touches_shared_fields(update_fields):
    return update_fields is None or bool(set(update_fields) & set(SHARED_FIELDS))


@receiver(pre_save, sender=User)
def remember_shared_fields(sender, instance, update_fields=None, **kwargs):
    instance._shared_before = None
    if instance._state.adding or not _touches_shared_fields(update_fields):
        return
    instance._shared_before = sender.objects.filter(pk=instance.pk).values(*SHARED_FIELDS).first()


@receiver(post_save, sender=User)
def queue_user_update(sender, instance, created, update_fields=None, **kwargs):
    before = getattr(instance, "_shared_before", None)
    if created or before is None:
        return
    if any(before[field] != getattr(instance, field) for field in SHARED_FIELDS):
        transaction.on_commit(lambda: notify_user_updated(instance))
