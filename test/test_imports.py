import importlib

import pytest


@pytest.mark.parametrize("name", ["AbstractDNSHandler", "EntryDNSHandler", "UpstreamHandler", "LocalZoneHandler"])
def test_handler_import(name):
    module = importlib.import_module(f"handler.{name}")
    assert hasattr(module, name)


def test_main_import():
    importlib.import_module("main")