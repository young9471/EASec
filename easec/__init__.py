"""EASec - Embodied AI Security Assessment Platform.

EASec turns a device APP (APK) and/or a live device address into a repeatable
security assessment: static APP reverse engineering, protocol-aware checks,
evidence-backed findings, generated PoC/exp scripts, sandboxed verification and
a Chinese-first vulnerability report.

The platform is designed to sit beside ARTEX-IOT (AGPL-3.0) as the assessment
plane: ARTEX-IOT keeps orchestration/UI/firmware components, EASec exposes its
capabilities through a CLI, an HTTP API and an MCP server.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]