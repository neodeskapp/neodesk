"""NeoDesk CDAP Python SDK — bridge framework for IoT and automation devices."""

from neodesk_cdap.bridge import CDAPBridge
from neodesk_cdap.config import RENAMED_KEYS, renamed_key
from neodesk_cdap.widgets import (
    Widget,
    gauge,
    toggle,
    button,
    text_widget,
    led,
    slider,
    select,
    chart,
    table,
)

__version__ = "1.0.0"
__all__ = [
    "CDAPBridge",
    "RENAMED_KEYS",
    "renamed_key",
    "Widget",
    "gauge",
    "toggle",
    "button",
    "text_widget",
    "led",
    "slider",
    "select",
    "chart",
    "table",
]
