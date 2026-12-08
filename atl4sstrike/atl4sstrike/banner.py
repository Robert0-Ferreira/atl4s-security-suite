"""Banner da Atlas Security Suite — globo + wordmark ATL4S + linha do escudo
+ tag do módulo. Mesmo banner dos demais módulos; a cor do módulo vem de
ATL4S_COLOR (STRIKE = laranja, default 208). Cores desligam fora de TTY,
sob --no-color ou ATL4S_NO_ANIM=1.
"""

from __future__ import annotations

import os
import sys

from .version import __version__

# STRIKE = laranja (módulo ofensivo). Sobrescreva com ATL4S_COLOR.
DEFAULT_COLOR = 208
MODULE_TAG = "ATL4SSTRIKE"

ART = r'''                 .-"""""-.
               .'    :    '.
              /   .--+--.   \
             |   /   :   \   |
             |--+----O----+--|
             |   \   :   /   |
              \   '--+--'   /
               '.    :    .'
                 '-.....-'

   █████╗ ████████╗██╗      ██╗  ██╗███████╗
  ██╔══██╗╚══██╔══╝██║      ██║  ██║██╔════╝
  ███████║   ██║   ██║      ███████║███████╗
  ██╔══██║   ██║   ██║      ╚════██║╚════██║
  ██║  ██║   ██║   ███████╗      ██║███████║
  ╚═╝  ╚═╝   ╚═╝   ╚══════╝      ╚═╝╚══════╝

               SECURITY SUITE

           ◉──────🛡──────◉

            A T L 4 S S T R I K E
            Offensive Validation'''


def banner(no_color: bool = False) -> str:
    color = os.environ.get("ATL4S_COLOR", str(DEFAULT_COLOR))
    use_color = (not no_color) and sys.stdout.isatty() and \
        os.environ.get("ATL4S_NO_ANIM") != "1"
    suite_plain = f"  Atlas Security Suite · {MODULE_TAG}  v{__version__}"
    if not use_color:
        return f"{ART}\n\n{suite_plain}\n"
    c = f"\033[38;5;{color}m"
    dim, grey, reset = "\033[2m", "\033[38;5;245m", "\033[0m"
    suite = (f"{dim}  Atlas Security Suite · {MODULE_TAG}{reset}  "
             f"{grey}v{__version__}{reset}")
    return f"{c}{ART}{reset}\n\n{suite}\n"
