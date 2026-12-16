"""The ``Session`` object a Windows Installer custom action script gets (JScript / VBScript run by msiexec).

Dynamic runs an MSI's script custom actions on the own evaluators; msiexec is not there, so this stands in for
its ``Session``: ``Session.Property("NAME")`` answers from the package's Property table (plus what its type-51
actions set and ``CustomActionData``), ``Session.Installer`` / ``Session.Database`` and the rest are inert.
Set only while such a script runs (``PROPS``); elsewhere ``Session`` stays undefined, as in WSH.
"""

from __future__ import annotations

import contextvars

PROPS: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar("msi_props", default=None)


def active() -> bool:
    return PROPS.get() is not None


def prop(name: str) -> str:
    """A property's value ("" when the package does not set it, as msiexec answers)."""
    return str((PROPS.get() or {}).get(str(name), ""))
