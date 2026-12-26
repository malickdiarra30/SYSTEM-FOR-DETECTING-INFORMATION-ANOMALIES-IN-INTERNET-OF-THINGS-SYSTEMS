# detection_app/templatetags/custom_filters.py
from django import template

register = template.Library()

@register.filter
def multiply(value, arg):
    """Multiplie value par arg"""
    try:
        return float(value) * float(arg)
    except (ValueError, TypeError):
        return 0

@register.filter
def floatformat(value, arg=0):
    """Formate un nombre avec un nombre spécifique de décimales"""
    try:
        return f"{float(value):.{int(arg)}f}"
    except (ValueError, TypeError):
        return value