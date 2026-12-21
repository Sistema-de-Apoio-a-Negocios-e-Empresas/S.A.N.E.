
import unittest
from unittest.mock import patch

from utils import (
    normalizar_identificador_url,
    validar_identificador_url,
    validar_email,
    validar_senha
)


class TestesValidacao(unittest.TestCase):

    # IDENTIFICADOR

    def test_normalizar_identificador(self):
        resultado = normalizar_identificador_url("Loja São João")
        self.assertEqual(resultado, "loja-sao-joao")

    def test_identificador_valido(self):
        valido, mensagem = validar_identificador_url("minha-loja-123")
        self.assertTrue(valido)
        self.assertIsNone(mensagem)

    def test_identificador_com_underscore(self):
        valido, mensagem = validar_identificador_url("minha_loja")
        self.assertFalse(valido)

    def test_identificador_com_hifen_inicial(self):
        valido, mensagem = validar_identificador_url("-minha-loja")
        self.assertFalse(valido)

    def test_identificador_com_hifen_final(self):
        valido, mensagem = validar_identificador_url("minha-loja-")
        self.assertFalse(valido)

    def test_identificador_com_hifens_consecutivos(self):
        valido, mensagem = validar_identificador_url("minha--loja")
        self.assertFalse(valido)

    def test_identificador_maior_que_100(self):
        valido, mensagem = validar_identificador_url("a" * 101)
        self.assertFalse(valido)

    # E-MAIL

    def test_email_valido(self):
        valido, mensagem = validar_email("teste@example.com")
        self.assertTrue(valido)

    def test_email_invalido(self):
        valido, mensagem = validar_email("email-invalido")
        self.assertFalse(valido)

    def test_email_com_espaco(self):
        valido, mensagem = validar_email("teste @example.com")
        self.assertFalse(valido)

    # SENHA

    @patch("utils.senha_comprometida", return_value=False)
    def test_senha_valida(self, mock_hibp):
        valido, mensagem = validar_senha("SenhaValida123")
        self.assertTrue(valido)

    def test_senha_curta(self):
        valido, mensagem = validar_senha("abc123")
        self.assertFalse(valido)

    def test_senha_com_espaco(self):
        valido, mensagem = validar_senha("Senha 123")
        self.assertFalse(valido)

    @patch("utils.senha_comprometida", return_value=True)
    def test_senha_comprometida(self, mock_hibp):
        valido, mensagem = validar_senha("SenhaComprometida123")
        self.assertFalse(valido)

    @patch("utils.senha_comprometida", side_effect=RuntimeError)
    def test_falha_na_consulta_hibp(self, mock_hibp):
        valido, mensagem = validar_senha("SenhaValida123")
        self.assertFalse(valido)
    
    @patch("utils.senha_comprometida", return_value=False)
    def test_senha_unicode_dentro_limite_bytes(self, mock_hibp):
        senha = "á" * 36  # 36 caracteres, 72 bytes

        valido, mensagem = validar_senha(senha)

        self.assertTrue(valido)

    def test_senha_unicode_acima_limite_bytes(self):
        senha = "á" * 37  # 37 caracteres, 74 bytes

        valido, mensagem = validar_senha(senha)

        self.assertFalse(valido)
        self.assertIn("72 bytes", mensagem)


if __name__ == "__main__":
    unittest.main(verbosity=2)
