"""Entradas administrativas e compatibilidade com os módulos do Control Plane."""

import sys
from pathlib import Path

src = str(Path(__file__).resolve().parents[2] / "src")
if src not in sys.path:
    sys.path.insert(0, src)

# Preserva os workflows e os imports v1. A implementação vive no domínio src.
__path__ = [str(Path(src) / "postgres_manager" / "administration")]
