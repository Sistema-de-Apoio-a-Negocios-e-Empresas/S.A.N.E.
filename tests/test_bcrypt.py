
import unittest

from flask import Flask
from flask_bcrypt import Bcrypt


class TestesBcrypt(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = Flask(__name__)
        cls.app.config["BCRYPT_LOG_ROUNDS"] = 4

        cls.bcrypt = Bcrypt(cls.app)

    def test_senha_ascii(self):
        senha = "SenhaValida123"

        with self.app.app_context():
            senha_hash = self.bcrypt.generate_password_hash(senha)

            self.assertTrue(
                self.bcrypt.check_password_hash(senha_hash, senha)
            )

    def test_senha_unicode_72_bytes(self):
        senha = "á" * 36

        with self.app.app_context():
            senha_hash = self.bcrypt.generate_password_hash(senha)

            self.assertTrue(
                self.bcrypt.check_password_hash(senha_hash, senha)
            )

    def test_senha_ascii_64_caracteres(self):
        senha = "A" * 64

        with self.app.app_context():
            senha_hash = self.bcrypt.generate_password_hash(senha)

            self.assertTrue(
                self.bcrypt.check_password_hash(senha_hash, senha)
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
