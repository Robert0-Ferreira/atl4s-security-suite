"""Identidade visual Atlas — mesmo globo, paleta ofensiva (laranja/magenta)."""

from __future__ import annotations

import sys

from .version import __version__

ORANGE = "\033[38;5;208m"
MAGENTA = "\033[38;5;198m"
DIM = "\033[2m"
RESET = "\033[0m"

GLOBE = r"""
        {o}.-=-.{r}
      {o}/ {m}.--.{o} \{r}     {o}ATL4S{m}STRIKE{r}
     {o}| {m}(() )){o} |{r}    {d}validação ofensiva controlada{r}
      {o}\ `--' /{r}     {d}suíte ATL4S · módulo 4 (ofensivo){r}
        {o}`-=-'{r}      {d}v{ver}{r}
"""


def banner(no_color: bool = False) -> str:
    if no_color or not sys.stdout.isatty():
        return (f"ATL4SSTRIKE v{__version__} — validação ofensiva controlada "
                f"(suíte ATL4S, módulo 4)\n")
    return GLOBE.format(o=ORANGE, m=MAGENTA, d=DIM, r=RESET, ver=__version__)
