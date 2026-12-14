import uuid

from django.conf import settings
from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.contrib.auth.models import PermissionsMixin
from django.core.validators import RegexValidator
from django.db import models
from django.db.models import F, Q
from django.db.models.functions import Lower
from django.utils import timezone


class UserManager(BaseUserManager):
    use_in_migrations = True

    def normalize_email(self, email):
        return super().normalize_email(email).strip().lower()

    def get_by_natural_key(self, email):
        # Makes login case-insensitive: "Foo@X.com" == "foo@x.com"
        return self.get(email__iexact=email)

    def _create_user(self, email, password, **extra_fields):
        if not email:
            raise ValueError("Users must have an email address")
        user = self.model(email=self.normalize_email(email), **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_user(self, email, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", False)
        extra_fields.setdefault("is_superuser", False)
        return self._create_user(email, password, **extra_fields)

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("email_verified", True)
        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")
        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")
        return self._create_user(email, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField("email address", unique=True)
    first_name = models.CharField(max_length=150, blank=True)
    last_name = models.CharField(max_length=150, blank=True)
    email_verified = models.BooleanField(default=False)

    # Profile, shared with client apps as the OIDC claims phone_number (scope
    # "phone"), address (scope "address") and picture (scope "profile").
    phone_number = models.CharField(
        max_length=20,
        blank=True,
        validators=[RegexValidator(r"^\+?\d{9,15}$", message="Enter a valid phone number, e.g. +8801712345678.")],
    )
    address = models.TextField(blank=True)
    # The picture is stored in the database (resized, re-encoded; see accounts/pictures.py)
    # so it needs no media volume and is covered by database backups. It is served at
    # /api/auth/pictures/<picture_key>/; the key changes on every upload.
    picture = models.BinaryField(blank=True, null=True, editable=False)
    picture_content_type = models.CharField(max_length=50, blank=True, editable=False)
    picture_key = models.CharField(max_length=64, blank=True, db_index=True, editable=False)

    class LoginMethod(models.TextChoices):
        PASSWORD = "password", "Email and password"
        GOOGLE = "google", "Google"

    # How the user last signed in (set with last_login). Shown in the admin dashboard;
    # every sign-in is also in the login history (axes AccessLog).
    last_login_method = models.CharField(max_length=20, choices=LoginMethod.choices, blank=True, editable=False)

    is_active = models.BooleanField(default=True)
    # One admin role: is_staff and is_superuser are always equal (see save()).
    is_staff = models.BooleanField(
        "staff status",
        default=False,
        help_text="Staff are admins: full access to the admin dashboard and Django admin.",
    )
    date_joined = models.DateTimeField(default=timezone.now)

    objects = UserManager()

    USERNAME_FIELD = "email"
    EMAIL_FIELD = "email"
    REQUIRED_FIELDS = []

    class Meta:
        constraints = [
            models.UniqueConstraint(Lower("email"), name="accounts_user_email_ci_unique"),
            models.CheckConstraint(
                condition=Q(is_staff=F("is_superuser")),
                name="accounts_user_staff_is_superuser",
            ),
        ]

    def __str__(self):
        return self.email

    @classmethod
    def from_db(cls, db, field_names, values):
        user = super().from_db(db, field_names, values)
        user._saved_is_admin = user.__dict__.get("is_staff")
        return user

    def _sync_admin_flags(self):
        """Keep is_staff == is_superuser. If only one was changed, that change wins."""
        if self.is_staff == self.is_superuser:
            return
        saved = getattr(self, "_saved_is_admin", None)
        if saved is None:                      # new user: either flag makes them an admin
            is_admin = True
        elif self.is_staff != saved:           # is_staff was changed
            is_admin = self.is_staff
        else:                                  # is_superuser was changed
            is_admin = self.is_superuser
        self.is_staff = self.is_superuser = is_admin

    def save(self, *args, **kwargs):
        self._sync_admin_flags()
        update_fields = kwargs.get("update_fields")
        if update_fields is not None and {"is_staff", "is_superuser"} & set(update_fields):
            kwargs["update_fields"] = set(update_fields) | {"is_staff", "is_superuser"}
        super().save(*args, **kwargs)
        self._saved_is_admin = self.is_staff

    def clean(self):
        super().clean()
        self.email = self.__class__.objects.normalize_email(self.email)

    def get_full_name(self):
        return f"{self.first_name} {self.last_name}".strip()

    def get_short_name(self):
        return self.first_name

    @property
    def picture_url(self):
        """Absolute, public URL of the profile picture, or "" if there is none."""
        if not self.picture_key:
            return ""
        return f"{settings.FRONTEND_URL}/api/auth/pictures/{self.picture_key}/"


class ExternalIdentity(models.Model):
    """A sign-in identity from an outside provider (e.g. Google) linked to a user."""

    class Provider(models.TextChoices):
        GOOGLE = "google", "Google"

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="external_identities")
    provider = models.CharField(max_length=20, choices=Provider.choices)
    subject = models.CharField(max_length=255, help_text="The provider's permanent user ID ('sub').")
    email = models.EmailField(help_text="Email at the provider when last used.")
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["provider", "subject"], name="accounts_external_identity_unique"),
            models.UniqueConstraint(fields=["user", "provider"], name="accounts_one_identity_per_provider"),
        ]

    def __str__(self):
        return f"{self.get_provider_display()} identity of {self.user}"


class LoginService(models.Model):
    """
    Which service a login was for: the app whose /o/authorize/ sent the user to the login
    page, or none (signed in on the SSO site itself). One per axes login row (AccessLog).
    """

    access_log = models.OneToOneField("axes.AccessLog", on_delete=models.CASCADE, related_name="service")
    application = models.ForeignKey(
        settings.OAUTH2_PROVIDER_APPLICATION_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+",
    )
    client_id = models.CharField(max_length=100, blank=True)
    service_name = models.CharField(max_length=255, blank=True, help_text="Kept if the service is deleted later.")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Login for {self.service_name or 'SSO portal'}"
