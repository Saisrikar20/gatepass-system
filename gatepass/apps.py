from django.apps import AppConfig


class GatepassConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "gatepass"

    def ready(self):
        import gatepass.signals  # noqa: F401
