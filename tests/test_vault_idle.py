import os

import pytest
from PySide6.QtCore import QEvent
from PySide6.QtWidgets import QApplication, QLineEdit, QWidget

from vault import VaultActivityFilter


@pytest.fixture(scope="module")
def qt_app():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    return QApplication.instance() or QApplication([])


def test_activity_in_child_dialog_widget_resets_idle_timer(qt_app):
    window = QWidget()
    child_dialog = QWidget(window)
    child_input = QLineEdit(child_dialog)
    calls = []
    activity_filter = VaultActivityFilter(window, lambda: calls.append("activity"))

    event = QEvent(QEvent.Type.KeyPress)
    assert activity_filter.eventFilter(child_input, event) is False
    assert calls == ["activity"]

    window.close()


def test_activity_outside_vault_window_does_not_reset_idle_timer(qt_app):
    window = QWidget()
    unrelated = QWidget()
    calls = []
    activity_filter = VaultActivityFilter(window, lambda: calls.append("activity"))

    event = QEvent(QEvent.Type.MouseButtonPress)
    assert activity_filter.eventFilter(unrelated, event) is False
    assert calls == []

    window.close()
    unrelated.close()
