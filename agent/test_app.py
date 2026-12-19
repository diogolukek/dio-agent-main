import os
import sqlite3
import tempfile
import unittest
from contextlib import closing

import app


class FazerLoginTests(unittest.TestCase):
    def setUp(self):
        self._diretorio_original = os.getcwd()
        self._diretorio_temporario = tempfile.TemporaryDirectory()
        os.chdir(self._diretorio_temporario.name)
        conexao = sqlite3.connect("banco_de_dados.db")
        try:
            conexao.execute(
                "CREATE TABLE usuarios (username TEXT, senha TEXT)"
            )
            conexao.execute(
                "INSERT INTO usuarios (username, senha) VALUES (?, ?)",
                ("aluno", "segredo"),
            )
            conexao.commit()
        finally:
            conexao.close()

    def tearDown(self):
        os.chdir(self._diretorio_original)
        self._diretorio_temporario.cleanup()

    def test_credenciais_legitimas_sao_aceitas(self):
        self.assertEqual(app.fazer_login("aluno", "segredo"), "Acesso Permitido")

    def test_senha_incorreta_e_negada(self):
        self.assertEqual(app.fazer_login("aluno", "incorreta"), "Acesso Negado")

    def test_entrada_manipulada_nao_contorna_login(self):
        self.assertEqual(
            app.fazer_login("' OR 1=1 --", "incorreta"), "Acesso Negado"
        )

    def test_senha_legada_e_convertida_apos_login_valido(self):
        self.assertEqual(app.fazer_login("aluno", "segredo"), "Acesso Permitido")
        with closing(sqlite3.connect("banco_de_dados.db")) as conexao:
            senha_salva = conexao.execute(
                "SELECT senha FROM usuarios WHERE username = ?", ("aluno",)
            ).fetchone()[0]
        self.assertTrue(senha_salva.startswith("pbkdf2_sha256$"))
        self.assertNotEqual(senha_salva, "segredo")
        self.assertEqual(app.fazer_login("aluno", "segredo"), "Acesso Permitido")

    def test_migracao_em_lote_converte_todas_as_senhas_legadas(self):
        with closing(sqlite3.connect("banco_de_dados.db")) as conexao:
            conexao.execute(
                "INSERT INTO usuarios (username, senha) VALUES (?, ?)",
                ("outra-aluna", "senha-segura"),
            )
            conexao.commit()

        self.assertEqual(app.migrar_senhas_legadas(), 2)
        with closing(sqlite3.connect("banco_de_dados.db")) as conexao:
            senhas_salvas = conexao.execute(
                "SELECT senha FROM usuarios ORDER BY username"
            ).fetchall()
        hashes_validos = all(
            senha.startswith("pbkdf2_sha256$") for (senha,) in senhas_salvas
        )
        self.assertTrue(hashes_validos)
        self.assertNotEqual(senhas_salvas[0], senhas_salvas[1])
        self.assertEqual(app.fazer_login("aluno", "segredo"), "Acesso Permitido")
        self.assertEqual(
            app.fazer_login("outra-aluna", "senha-segura"), "Acesso Permitido"
        )

    def test_migracao_invalida_faz_rollback(self):
        with closing(sqlite3.connect("banco_de_dados.db")) as conexao:
            conexao.execute(
                "INSERT INTO usuarios (username, senha) VALUES (?, ?)",
                ("conta-sem-senha", ""),
            )
            conexao.commit()

        with self.assertRaises(ValueError):
            app.migrar_senhas_legadas()
        with closing(sqlite3.connect("banco_de_dados.db")) as conexao:
            senha_aluno = conexao.execute(
                "SELECT senha FROM usuarios WHERE username = ?", ("aluno",)
            ).fetchone()[0]
        self.assertEqual(senha_aluno, "segredo")

    def test_hash_novo_pode_ser_verificado(self):
        senha_hash = app.gerar_hash_senha("senha-forte")
        with closing(sqlite3.connect("banco_de_dados.db")) as conexao:
            conexao.execute(
                "INSERT INTO usuarios (username, senha) VALUES (?, ?)",
                ("nova-aluna", senha_hash),
            )
            conexao.commit()
        self.assertEqual(
            app.fazer_login("nova-aluna", "senha-forte"), "Acesso Permitido"
        )


if __name__ == "__main__":
    unittest.main()
