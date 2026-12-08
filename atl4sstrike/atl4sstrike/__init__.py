"""ATL4SSTRIKE — módulo de validação ofensiva controlada da suíte ATL4S.

Quarto módulo da suíte e primeiro ofensivo. Consome os findings do
ATL4SVULN e promove SUSPECTED -> CONFIRMED por meio de validação prática
NÃO destrutiva (marcadores benignos), coletando evidência reproduzível e
pontuando a qualidade da prova (Evidence Score).

Princípio de projeto: o STRIKE prova que a condição de exploração existe e
documenta; ele NÃO executa a exploração destrutiva (RCE, webshell,
exfiltração, movimentação lateral). O caminho de exploração é apontado no
pacote de handoff para condução manual pelo operador em seu próprio
ferramental (ex.: Metasploit), dentro da autorização do engajamento.
"""

from .version import __version__

__all__ = ["__version__"]
