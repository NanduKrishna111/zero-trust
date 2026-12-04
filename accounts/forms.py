from django import forms
from .models import User


class UserForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ['email', 'fullname', 'phone', 'role', 'status', 'is_active', 'is_blocked']
