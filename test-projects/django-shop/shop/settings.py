SECRET_KEY = "django-insecure-8x$FAKEFAKEFAKEFAKEFAKE0123456789"
DEBUG = True
ALLOWED_HOSTS = ["*"]

INSTALLED_APPS = ["rest_framework", "corsheaders", "store"]
CORS_ALLOW_ALL_ORIGINS = True
SESSION_COOKIE_SECURE = False

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "shop",
        "USER": "shop",
        "PASSWORD": "Sh0p-Prod-Pa55!",
        "HOST": "db",
    }
}

EMAIL_HOST_PASSWORD = "mailFAKE-9a8b7c6d5e"
