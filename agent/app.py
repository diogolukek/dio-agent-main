import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing


_ITERACOES_PBKDF2 = 600_000
_ITERACOES_MINIMAS = 100_000
_ITERACOES_MAXIMAS = 1_000_000
_PREFIXO_HASH = "pbkdf2_sha256$"
_TAMANHO_MAXIMO_SENHA = 1024


def gerar_hash_senha(senha):
    """Gera um hash PBKDF2 com salt aleatório para armazenar no banco."""
    if not isinstance(senha, str) or not 1 <= len(senha) <= _TAMANHO_MAXIMO_SENHA:
        raise ValueError("A senha deve conter entre 1 e 1024 caracteres.")

    salt = secrets.token_bytes(16)
    hash_senha = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2
    )
    return f"{_PREFIXO_HASH}{_ITERACOES_PBKDF2}${salt.hex()}${hash_senha.hex()}"


def migrar_senhas_legadas(caminho_banco="banco_de_dados.db"):
    """Converte senhas em texto puro antes de publicar esta versão.

    A operação é transacional. Se uma senha não puder ser migrada, a operação
    é desfeita e a conta correspondente deve ter sua senha redefinida.
    """
    quantidade_migrada = 0
    with closing(sqlite3.connect(caminho_banco)) as conexao:
        with conexao:
            usuarios = conexao.execute(
                "SELECT username, senha FROM usuarios"
            ).fetchall()

            for usuario, senha_armazenada in usuarios:
                if (
                    isinstance(senha_armazenada, str)
                    and senha_armazenada.startswith(_PREFIXO_HASH)
                ):
                    continue
                if not isinstance(senha_armazenada, str):
                    raise ValueError(
                        "Há uma senha inválida; redefina essa conta antes da migração."
                    )

                hash_senha = gerar_hash_senha(senha_armazenada)
                cursor = conexao.execute(
                    "UPDATE usuarios SET senha = ? "
                    "WHERE username = ? AND senha = ?",
                    (hash_senha, usuario, senha_armazenada),
                )
                quantidade_migrada += max(cursor.rowcount, 0)

    return quantidade_migrada


def _verificar_hash_senha(senha, valor_armazenado):
    try:
        algoritmo, iteracoes_texto, salt_texto, hash_texto = valor_armazenado.split("$")
        iteracoes = int(iteracoes_texto)
        salt = bytes.fromhex(salt_texto)
        hash_esperado = bytes.fromhex(hash_texto)
    except (AttributeError, TypeError, ValueError):
        return False

    if (
        algoritmo != "pbkdf2_sha256"
        or not _ITERACOES_MINIMAS <= iteracoes <= _ITERACOES_MAXIMAS
        or len(salt) != 16
        or len(hash_esperado) != 32
    ):
        return False

    hash_calculado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, iteracoes
    )
    return hmac.compare_digest(hash_calculado, hash_esperado)


def fazer_login(usuario, senha, caminho_banco="banco_de_dados.db"):
    """Autentica um usuário e migra a senha legada após um login válido."""
    if (
        not isinstance(usuario, str)
        or not usuario
        or not isinstance(senha, str)
        or not 1 <= len(senha) <= _TAMANHO_MAXIMO_SENHA
    ):
        return "Acesso Negado"

    with closing(sqlite3.connect(caminho_banco)) as conexao:
        with conexao:
            resultado = conexao.execute(
                "SELECT senha FROM usuarios WHERE username = ? LIMIT 1",
                (usuario,),
            ).fetchone()

            if resultado is None or not isinstance(resultado[0], str):
                return "Acesso Negado"

            senha_armazenada = resultado[0]
            if senha_armazenada.startswith(_PREFIXO_HASH):
                senha_valida = _verificar_hash_senha(senha, senha_armazenada)
            else:
                # Compatibilidade temporária: atualiza a senha legada após validar.
                senha_valida = hmac.compare_digest(
                    senha.encode("utf-8"), senha_armazenada.encode("utf-8")
                )
                if senha_valida:
                    conexao.execute(
                        "UPDATE usuarios SET senha = ? "
                        "WHERE username = ? AND senha = ?",
                        (gerar_hash_senha(senha), usuario, senha_armazenada),
                    )

            return "Acesso Permitido" if senha_valida else "Acesso Negado"
