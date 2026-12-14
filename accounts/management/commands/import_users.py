"""
One-time import of a client app's users (e.g. Kagoj) into the SSO.

    python manage.py import_users kagoj_users.json --map-out kagoj_sso_map.json [--dry-run]

Input: the JSON list written by the client's export command (Kagoj:
`export_users_for_sso`). Output (--map-out): {"links": {client_user_id: sso_user_id},
"report": {...}} for the client's link command (Kagoj: `link_sso_users`).

Rules, per entry:
- Email already on the SSO and verified: password and name are left alone; empty
  phone/address/picture are filled in; the user is linked.
- Email already on the SSO but never verified: NOT linked (whoever registered it never
  proved they own the address, so they must not inherit the client account). Reported
  as a conflict for an admin to resolve.
- New email: created with the SAME USER ID as in the client app (Kagoj ids are UUIDs,
  like the SSO's), so the user's id is identical everywhere and the client keeps its
  ids. Run the import before the SSO opens to the public, so nobody gets an SSO
  account with a different id first. Created with the same password hash (Django hashes are portable; the SSO
  upgrades them to Argon2 at the next sign-in), email marked verified, is_active copied.
- google_sub: linked as the user's Google identity unless it already belongs to someone.
Re-running is safe: already-imported users are found by email and simply linked again.
"""
import base64
import binascii
import json
import uuid
from collections import Counter

from django.conf import settings
from django.contrib.auth.hashers import identify_hasher
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.core.validators import validate_email
from django.db import transaction

from accounts.models import ExternalIdentity, User
from accounts.pictures import PictureError, set_picture


class DryRunRollback(Exception):
    pass


def usable_hash(value):
    """The hash if this SSO can check it, else None (the account gets an unusable password)."""
    if not value or value.startswith("!"):
        return None
    try:
        hasher = identify_hasher(value)
    except ValueError:
        return None
    allowed = {path.rsplit(".", 1)[-1] for path in settings.PASSWORD_HASHERS}
    return value if type(hasher).__name__ in allowed else None


def split_name(full_name):
    first, _, last = (full_name or "").strip().partition(" ")
    return first[:150], last.strip()[:150]


class Command(BaseCommand):
    help = "Import a client app's users (export JSON) into the SSO and write a user-id map."

    def add_arguments(self, parser):
        parser.add_argument("input", help="JSON file from the client app's export command")
        parser.add_argument("--map-out", required=True, help="Where to write the id map and report (JSON)")
        parser.add_argument("--dry-run", action="store_true", help="Do everything, then roll back")

    def handle(self, *args, **options):
        try:
            with open(options["input"], encoding="utf-8") as fh:
                entries = json.load(fh)
        except (OSError, ValueError) as exc:
            raise CommandError(f"Cannot read {options['input']}: {exc}") from exc
        if not isinstance(entries, list):
            raise CommandError("The input must be a JSON list of users.")

        self.links, self.problems, self.counts = {}, [], Counter()
        try:
            with transaction.atomic():
                for entry in entries:
                    self.import_entry(entry)
                if options["dry_run"]:
                    raise DryRunRollback
        except DryRunRollback:
            pass

        result = {
            "dry_run": options["dry_run"],
            "links": self.links,
            "report": {"counts": dict(self.counts), "problems": self.problems},
        }
        with open(options["map_out"], "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)

        for key, value in sorted(self.counts.items()):
            self.stdout.write(f"{key}: {value}")
        for problem in self.problems:
            self.stdout.write(self.style.WARNING(f"{problem['client_id']} {problem['email']}: {problem['problem']}"))
        verb = "Would link" if options["dry_run"] else "Linked"
        self.stdout.write(self.style.SUCCESS(f"{verb} {len(self.links)} of {len(entries)} users. Map: {options['map_out']}"))

    def problem(self, entry, text):
        self.problems.append({"client_id": str(entry.get("kagoj_id", "")), "email": entry.get("email", ""), "problem": text})
        self.counts["problems"] += 1

    def import_entry(self, entry):
        client_id = str(entry.get("kagoj_id") or "")
        email = User.objects.normalize_email(entry.get("email") or "")
        try:
            validate_email(email)
        except ValidationError:
            email = ""
        if not client_id or not email:
            self.problem(entry, "missing id or invalid email; skipped")
            return

        # One savepoint per user: a failure skips this user, not the whole import.
        try:
            with transaction.atomic():
                user = User.objects.filter(email__iexact=email).first()
                if user is None:
                    user = self.create_user(entry, email)
                elif not user.email_verified:
                    self.problem(entry, "an unverified SSO account already uses this email; not linked")
                    return
                else:
                    self.fill_profile(user, entry)
                    self.counts["existing_linked"] += 1
                self.link_google(user, entry)
        except Exception as exc:  # report and continue with the next user
            self.problem(entry, f"failed: {exc.__class__.__name__}: {exc}")
            return
        self.links[client_id] = str(user.pk)

    def create_user(self, entry, email):
        first, last = split_name(entry.get("full_name"))
        user = User(
            **self.same_id(entry),
            email=email,
            first_name=first,
            last_name=last,
            email_verified=True,  # an existing account of the client app
            is_active=bool(entry.get("is_active", True)),
        )
        password_hash = usable_hash(entry.get("password_hash"))
        if password_hash:
            user.password = password_hash
        else:
            user.set_unusable_password()
            self.counts["created_without_password"] += 1
        self.apply_profile(user, entry)
        user.full_clean(exclude=["password"])
        user.save()
        self.counts["created"] += 1
        if not user.is_active:
            self.counts["created_inactive"] += 1
        return user

    def same_id(self, entry):
        """{"id": the client's user id} if it is a UUID not already used on the SSO."""
        try:
            user_id = uuid.UUID(str(entry.get("kagoj_id")))
        except ValueError:
            self.counts["created_with_new_id"] += 1
            return {}
        if User.objects.filter(pk=user_id).exists():
            self.counts["created_with_new_id"] += 1
            return {}
        return {"id": user_id}

    def fill_profile(self, user, entry):
        """Fill only empty fields on an existing SSO account."""
        before = (user.first_name, user.last_name, user.phone_number, user.address, user.picture_key)
        if not user.first_name and not user.last_name:
            user.first_name, user.last_name = split_name(entry.get("full_name"))
        self.apply_profile(user, entry, only_empty=True)
        if before != (user.first_name, user.last_name, user.phone_number, user.address, user.picture_key):
            user.full_clean(exclude=["password"])
            user.save()
            self.counts["existing_profile_filled"] += 1

    def apply_profile(self, user, entry, only_empty=False):
        phone = (entry.get("phone_number") or "").strip()
        if phone and not (only_empty and user.phone_number):
            user.phone_number = phone
        address = (entry.get("address") or "").strip()
        if address and not (only_empty and user.address):
            user.address = address
        picture = entry.get("picture_base64")
        if picture and not (only_empty and user.picture_key):
            try:
                set_picture(user, base64.b64decode(picture, validate=True))
            except (binascii.Error, PictureError) as exc:
                self.problem(entry, f"picture not imported: {exc}")

    def link_google(self, user, entry):
        subject = str(entry.get("google_sub") or "").strip()
        if not subject:
            return
        owner = ExternalIdentity.objects.filter(provider=ExternalIdentity.Provider.GOOGLE, subject=subject).first()
        if owner:
            if owner.user_id != user.pk:
                self.problem(entry, "this Google account is already linked to another SSO user; Google not linked")
            return
        if user.external_identities.filter(provider=ExternalIdentity.Provider.GOOGLE).exists():
            self.problem(entry, "this SSO user already has a different Google account; Google not linked")
            return
        ExternalIdentity.objects.create(
            user=user, provider=ExternalIdentity.Provider.GOOGLE, subject=subject, email=user.email,
        )
        self.counts["google_linked"] += 1
