from django.contrib.auth.models import AbstractUser
from django.db import models
import bcrypt


class User(AbstractUser):
    email = models.EmailField(unique=True)

    def set_password(self, raw_password):
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(raw_password.encode('utf-8'), salt)
        self.password = hashed.decode('utf-8')

    def check_password(self, raw_password):
        try:
            return bcrypt.checkpw(
                raw_password.encode('utf-8'),
                self.password.encode('utf-8')
            )
        except (ValueError, TypeError):
            return False