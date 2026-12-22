
from unittest.mock import MagicMock
import pytest

from app import create_app
import routes.auth as auth


def test_cadastro_trata_integrity_error(monkeypatch):
    # Arrange: prepara a aplicação para testes.
    app = create_app()
    app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False
    )

    # Simula o cursor e a conexão MySQL.
    cursor = MagicMock()
    conexao = MagicMock()
    conexao.cursor.return_value = cursor

    # As consultas prévias não encontram duplicidades.
    cursor.fetchone.return_value = None

    # Simula uma duplicidade no INSERT de usuários.
    def executar_sql(sql, parametros=None):
        if "INSERT INTO usuarios" in sql:
            raise auth.IntegrityError(
                1062,
                "Duplicate entry for key 'usuarios.email'"
            )

    cursor.execute.side_effect = executar_sql

    # Substitui a conexão real pela simulada.
    monkeypatch.setattr(
        type(auth.mysql),
        "connect",
        property(lambda self: conexao)
    )

    # Evita executar validações externas ou operações reais.
    monkeypatch.setattr(
        auth,
        "validar_email",
        lambda email: (True, None)
    )
    monkeypatch.setattr(
        auth,
        "validar_senha",
        lambda senha: (True, None)
    )
    monkeypatch.setattr(
        auth,
        "validar_identificador_url",
        lambda identificador: (True, None)
    )
    monkeypatch.setattr(
        auth,
        "gerar_token_verificacao",
        lambda: ("token_ficticio", "hash_ficticio")
    )
    monkeypatch.setattr(
        auth.bcrypt,
        "generate_password_hash",
        lambda senha: b"hash_ficticio"
    )

    # Act: envia o formulário de cadastro.
    client = app.test_client()

    resposta = client.post(
        "/cadastrar",
        data={
            "nome": "Empresa de teste",
            "email": "teste@example.com",
            "senha": "SenhaFicticia123",
            "senha2": "SenhaFicticia123",
            "identificador_url": "empresa-teste"
        }
    )

    # Assert: verifica o comportamento esperado.
    assert resposta.status_code == 302

    assert conexao.rollback.call_count == 1
    assert conexao.begin.call_count == 1

    cursor.close.assert_called_once()

    with client.session_transaction() as sessao:
        mensagens = sessao.get("_flashes", [])

    assert (
        "warning",
        "E-mail ou identificador de URL já cadastrado."
    ) in mensagens


def test_cadastro_faz_rollback_se_empresa_falhar(monkeypatch):
    # Arrange: prepara a aplicação.
    app = create_app()
    app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False
    )

    # Simula cursor e conexão.
    cursor = MagicMock()
    conexao = MagicMock()
    conexao.cursor.return_value = cursor

    cursor.fetchone.return_value = None

    # Simula falha somente na inserção da empresa.
    def executar_sql(sql, parametros=None):
        sql_normalizado = " ".join(sql.lower().split())

        if "insert into empresas" in sql_normalizado:
            raise auth.IntegrityError(
                1452,
                "Foreign key constraint fails"
            )

    cursor.execute.side_effect = executar_sql

    monkeypatch.setattr(
        type(auth.mysql),
        "connect",
        property(lambda self: conexao)
    )

    # Simula as validações e operações externas.
    monkeypatch.setattr(
        auth,
        "validar_email",
        lambda email: (True, None)
    )
    monkeypatch.setattr(
        auth,
        "validar_senha",
        lambda senha: (True, None)
    )
    monkeypatch.setattr(
        auth,
        "validar_identificador_url",
        lambda identificador: (True, None)
    )
    monkeypatch.setattr(
        auth,
        "gerar_token_verificacao",
        lambda: ("token_ficticio", "hash_ficticio")
    )
    monkeypatch.setattr(
        auth.bcrypt,
        "generate_password_hash",
        lambda senha: b"hash_ficticio"
    )

    # Act: envia o cadastro.
    client = app.test_client()

    resposta = client.post(
        "/cadastrar",
        data={
            "nome": "Empresa de teste",
            "email": "teste@example.com",
            "senha": "SenhaFicticia123",
            "senha2": "SenhaFicticia123",
            "identificador_url": "empresa-teste"
        }
    )

    # Assert: verifica o comportamento transacional.
    assert resposta.status_code == 302

    conexao.begin.assert_called_once()
    conexao.commit.assert_not_called()
    conexao.rollback.assert_called_once()

    # Cinco comandos: duas consultas e três inserções.
    assert cursor.execute.call_count == 5

    cursor.close.assert_called_once()

    with client.session_transaction() as sessao:
        mensagens = sessao.get("_flashes", [])

    assert (
        "danger",
        "Não foi possível concluir o cadastro. Tente novamente."
    ) in mensagens
