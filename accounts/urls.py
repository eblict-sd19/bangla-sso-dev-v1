from django.urls import path

from . import views

app_name = "accounts"

urlpatterns = [
    path("csrf/", views.CsrfTokenView.as_view(), name="csrf"),
    path("login/", views.LoginView.as_view(), name="login"),
    path("logout/", views.LogoutView.as_view(), name="logout"),
    path("me/", views.MeView.as_view(), name="me"),
    path("me/picture/", views.MePictureView.as_view(), name="me-picture"),
    path("return-target/", views.ReturnTargetView.as_view(), name="return-target"),
    path("pictures/<str:key>/", views.PictureView.as_view(), name="picture"),
    path("register/", views.RegisterView.as_view(), name="register"),
    path("verify-email/", views.VerifyEmailView.as_view(), name="verify-email"),
    path("verify-email/resend/", views.ResendVerificationView.as_view(), name="verify-email-resend"),
    path("password-reset/", views.PasswordResetRequestView.as_view(), name="password-reset"),
    path("google/login/", views.GoogleLoginView.as_view(), name="google-login"),
    path("google/callback/", views.GoogleCallbackView.as_view(), name="google-callback"),
    path("password-reset/confirm/", views.PasswordResetConfirmView.as_view(), name="password-reset-confirm"),
]
