from kerbo_s.parsers.kerberos_conf import (
    duration_seconds,
    include_targets,
    load_profile,
    parse_profile,
)

KDC_CONF = """[kdcdefaults]
    kdc_ports = 750,88

[realms]
    KERBO.LAB = {
        database_name = /var/lib/krb5kdc/principal
        max_life = 25h 0m 0s
        max_renewable_life = 8d 0h 0m 0s
        supported_enctypes = aes256-cts-hmac-sha1-96:normal rc4-hmac:normal
    }
"""

KRB5_CONF = """[libdefaults]
\tdefault_realm = KERBO.LAB
\tallow_weak_crypto = true
\tticket_lifetime = 24h
# a comment
[realms]
\tKERBO.LAB = {
\t\tkdc = kdc.kerbo.lab
\t}
"""


def settings(text, label):
    found, errors = parse_profile(text, label)
    assert errors == []
    return {s.object_id: s.value for s in found}


def test_tc_col_03_kdc_conf_realm_settings():
    s = settings(KDC_CONF, "kdc.conf")
    assert s["kdc.conf/realms/KERBO.LAB/max_life"] == "25h 0m 0s"
    assert s["kdc.conf/realms/KERBO.LAB/supported_enctypes"].endswith("rc4-hmac:normal")
    assert s["kdc.conf/kdcdefaults/kdc_ports"] == "750,88"


def test_tc_col_03_krb5_conf_libdefaults_and_tabs():
    s = settings(KRB5_CONF, "krb5.conf")
    assert s["krb5.conf/libdefaults/allow_weak_crypto"] == "true"
    assert s["krb5.conf/realms/KERBO.LAB/kdc"] == "kdc.kerbo.lab"


def test_tc_col_03_bad_line_is_an_error_not_a_crash():
    found, errors = parse_profile("[libdefaults]\n  this is not a setting\n  ok = 1\n", "krb5.conf")
    assert [s.key for s in found] == ["ok"] and len(errors) == 1


def test_tc_col_03_durations():
    assert duration_seconds("25h 0m 0s") == 90000
    assert duration_seconds("8d 0h 0m 0s") == 8 * 86400
    assert duration_seconds("7d") == 7 * 86400
    assert duration_seconds("24h") == 86400
    assert duration_seconds("10:00:00") == 36000
    assert duration_seconds("36000") == 36000
    assert duration_seconds("forever") is None


def test_tc_col_03_include_directives_are_not_errors():
    found, errors = parse_profile("includedir /etc/krb5.conf.d/\ninclude /etc/krb5.extra\n[libdefaults]\n  ok = 1\n", "krb5.conf")
    assert errors == [] and [s.key for s in found] == ["ok"]

def test_tc_col_03_include_targets_ignore_modules():
    text = (
        "include /etc/krb5.extra\n"
        "includedir /etc/krb5.conf.d/\n"
        "module openssl:/usr/lib/krb5/plugin.so\n"
    )

    assert include_targets(text) == [
        ("include", "/etc/krb5.extra"),
        ("includedir", "/etc/krb5.conf.d/"),
    ]

def test_tc_col_03_included_file_settings_are_read(tmp_path):
    main_file = tmp_path / "krb5.conf"
    included_file = tmp_path / "extra.conf"

    main_file.write_text(
        f"include {included_file}\n"
        "[libdefaults]\n"
        "default_realm = KERBO.LAB\n",
        encoding="utf-8",
    )

    included_file.write_text(
        "[libdefaults]\n"
        "allow_weak_crypto = true\n",
        encoding="utf-8",
    )

    found, errors = load_profile(main_file, "krb5.conf")

    assert errors == []

    values = {setting.object_id: setting.value for setting in found}
    included_label = str(included_file).replace("\\", "/")

    assert values["krb5.conf/libdefaults/default_realm"] == "KERBO.LAB"
    assert (
        values[
            f"krb5.conf>{included_label}/libdefaults/allow_weak_crypto"
        ]
        == "true"
    )

def test_tc_col_03_includedir_reads_conf_files_only(tmp_path):
    main_file = tmp_path / "krb5.conf"
    included_dir = tmp_path / "krb5.conf.d"
    included_dir.mkdir()

    main_file.write_text(
        f"includedir {included_dir}\n",
        encoding="utf-8",
    )

    (included_dir / "crypto.conf").write_text(
        "[libdefaults]\n"
        "permitted_enctypes = aes256-cts-hmac-sha1-96\n",
        encoding="utf-8",
    )

    (included_dir / "defaults").write_text(
        "[libdefaults]\n"
        "dns_lookup_kdc = false\n",
        encoding="utf-8",
    )

    (included_dir / "notes.txt").write_text(
        "[libdefaults]\n"
        "invalid_text_file = true\n",
        encoding="utf-8",
    )

    (included_dir / "backup.conf~").write_text(
        "[libdefaults]\n"
        "invalid_backup_file = true\n",
        encoding="utf-8",
    )

    found, errors = load_profile(main_file, "krb5.conf")

    assert errors == []

    keys = {setting.key for setting in found}

    assert "permitted_enctypes" in keys
    assert "dns_lookup_kdc" in keys
    assert "invalid_text_file" not in keys
    assert "invalid_backup_file" not in keys

def test_tc_col_03_include_loop_stops_with_error(tmp_path):
    first_file = tmp_path / "first.conf"
    second_file = tmp_path / "second.conf"

    first_file.write_text(
        f"include {second_file}\n"
        "[libdefaults]\n"
        "default_realm = KERBO.LAB\n",
        encoding="utf-8",
    )

    second_file.write_text(
        f"include {first_file}\n"
        "[libdefaults]\n"
        "dns_lookup_kdc = false\n",
        encoding="utf-8",
    )

    found, errors = load_profile(first_file, "krb5.conf")

    keys = {setting.key for setting in found}

    assert "default_realm" in keys
    assert "dns_lookup_kdc" in keys
    assert any("include loop" in message for _, message in errors)
