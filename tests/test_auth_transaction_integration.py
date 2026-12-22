import pytest

from MySQLdb import OperationalError
from app import create_app
from extensions import mysql

from unittest.mock import patch

from routes import auth

@pytest.fixture
def app_teste():
    app = create_app({
        "MYSQL_DB": "catalogo_test",
        "TESTING": True,
        "WTF_CSRF_ENABLED": False
    })

    yield app

    # Encerra a conexão ao final do teste.
    with app.app_context():
        mysql.connection.rollback()


def test_conexao_ao_banco_de_teste(app_teste):
    with app_teste.app_context():
        cur = mysql.connection.cursor()

        try:
            cur.execute("SELECT DATABASE() AS banco")
            resultado = cur.fetchone()

            assert resultado[0] == "catalogo_test"

        finally:
            cur.close()
            
def test_rollback_real_no_mysql(app_teste):
    email = "rollback_integracao@example.com"
    identificador = "rollback-integracao"

    with app_teste.app_context():
        cur = mysql.connection.cursor()

        try:
            # Limpa possíveis registros de uma execução anterior.
            cur.execute(
                """
                DELETE FROM tokens_verificacao_email
                WHERE usuario_id IN (
                    SELECT id FROM usuarios WHERE email = %s
                )
                """,
                (email,)
            )
            cur.execute(
                "DELETE FROM empresas WHERE identificador_url = %s",
                (identificador,)
            )
            cur.execute(
                "DELETE FROM usuarios WHERE email = %s",
                (email,)
            )

            mysql.connection.commit()

            # Garante que não exista um trigger de execução anterior.
            cur.execute(
                "DROP TRIGGER IF EXISTS teste_bloquear_empresa"
            )

            # Cria o trigger temporário para provocar a falha.
            cur.execute("""
                CREATE TRIGGER teste_bloquear_empresa
                BEFORE INSERT ON empresas
                FOR EACH ROW
                SIGNAL SQLSTATE '45000'
                SET MESSAGE_TEXT = 'Falha controlada para teste de transação'
            """)

        finally:
            cur.close()

    try:
        client = app_teste.test_client()

        with patch.object(
            auth, "validar_email", return_value=(True, None)
        ), patch.object(
            auth, "validar_senha", return_value=(True, None)
        ), patch.object(
            auth, "validar_identificador_url", return_value=(True, None)
        ), patch.object(
            auth,
            "gerar_token_verificacao",
            return_value=("token_ficticio", "hash_ficticio")
        ), patch.object(
            auth.bcrypt,
            "generate_password_hash",
            return_value=b"hash_ficticio"
        ):

            with pytest.raises(OperationalError) as erro:
                client.post("/cadastrar", data={
                    "nome": "Empresa de teste",
                    "email": email,
                    "senha": "SenhaFicticia123",
                    "senha2": "SenhaFicticia123",
                    "identificador_url": identificador
                })

            assert erro.value.args[0] == 1644

        # Verifica diretamente no MySQL se houve rollback.
        with app_teste.app_context():
            cur = mysql.connection.cursor()

            try:
                cur.execute(
                    "SELECT id FROM usuarios WHERE email = %s",
                    (email,)
                )
                assert cur.fetchone() is None

                cur.execute(
                    "SELECT id FROM empresas WHERE identificador_url = %s",
                    (identificador,)
                )
                assert cur.fetchone() is None

                cur.execute(
                    "SELECT id FROM tokens_verificacao_email "
                    "WHERE token_hash = %s",
                    ("hash_ficticio",)
                )
                assert cur.fetchone() is None

            finally:
                cur.close()

    finally:
        # Remove o trigger mesmo se o teste falhar.
        with app_teste.app_context():
            cur = mysql.connection.cursor()

            try:
                cur.execute(
                    "DROP TRIGGER IF EXISTS teste_bloquear_empresa"
                )
            finally:
                cur.close()
    
def test_cadastro_persiste_todos_os_registros(app_teste):
    email = "cadastro_integracao@example.com"
    identificador = "cadastro-integracao"
    token_hash = "hash_cadastro_integracao"
    
    with app_teste.app_context():
        cur = mysql.connection.cursor()

        try:
            # Remove token de uma execução anterior.
            cur.execute(
                """
                DELETE FROM tokens_verificacao_email
                WHERE usuario_id IN (
                    SELECT id FROM usuarios WHERE email = %s
                )
                """,
                (email,)
            )

            # Remove empresa anterior.
            cur.execute(
                "DELETE FROM empresas WHERE identificador_url = %s",
                (identificador,)
            )

            # Remove usuário anterior.
            cur.execute(
                "DELETE FROM usuarios WHERE email = %s",
                (email,)
            )

            mysql.connection.commit()

        finally:
            cur.close()

    client = app_teste.test_client()

    with patch.object(
        auth, "validar_email", return_value=(True, None)
    ), patch.object(
        auth, "validar_senha", return_value=(True, None)
    ), patch.object(
        auth, "validar_identificador_url", return_value=(True, None)
    ), patch.object(
        auth,
        "gerar_token_verificacao",
        return_value=("token_ficticio", token_hash)
    ), patch.object(
        auth.bcrypt,
        "generate_password_hash",
        return_value=b"hash_ficticio"
    ), patch.object(
        auth, "enviar_email_verificacao"
    ) as mock_email:

        resposta = client.post("/cadastrar", data={
            "nome": "Empresa de integração",
            "email": email,
            "senha": "SenhaFicticia123",
            "senha2": "SenhaFicticia123",
            "identificador_url": identificador
        })

    assert resposta.status_code == 302
    mock_email.assert_called_once()

    with app_teste.app_context():
        cur = mysql.connection.cursor()

        try:
            cur.execute(
                "SELECT id, email_verificado FROM usuarios WHERE email = %s",
                (email,)
            )
            usuario = cur.fetchone()

            assert usuario is not None
            usuario_id = usuario[0]
            assert usuario[1] == 0

            cur.execute(
                """
                SELECT usuario_id, token_hash
                FROM tokens_verificacao_email
                WHERE token_hash = %s
                """,
                (token_hash,)
            )
            token = cur.fetchone()

            assert token is not None
            assert token[0] == usuario_id

            cur.execute(
                """
                SELECT usuario_id, nome
                FROM empresas
                WHERE identificador_url = %s
                """,
                (identificador,)
            )
            empresa = cur.fetchone()

            assert empresa is not None
            assert empresa[0] == usuario_id
            assert empresa[1] == "Empresa de integração"

        finally:
            cur.close()

        mysql.connection.rollback()