/* leak_fingerprints.yar — structural leak fingerprints.
 *
 * Metadata-only scanning: the platform returns rule/tags/offsets, never
 * matched bytes. Rules target structure, not a specific victim.
 *
 * For authorized IR fragments and public metadata only.
 */

rule SQL_Dump_MySQL : sql_dump
{
    meta:
        description = "MySQL dump header plus dump statements"
        severity = "medium"
        author = "voron"
    strings:
        $mysql      = "-- MySQL dump" ascii nocase
        $insert     = "INSERT INTO" ascii nocase
        $create     = "CREATE TABLE" ascii nocase
        $lock       = "LOCK TABLES" ascii nocase
    condition:
        $mysql and 1 of ($insert, $create, $lock)
}

rule SQL_Dump_PostgreSQL : sql_dump
{
    meta:
        description = "PostgreSQL dump header or pg_dump output"
        severity = "medium"
        author = "voron"
    strings:
        $pg_header  = "PostgreSQL database dump" ascii nocase
        $pg_dump    = "pg_dump" ascii nocase
        $copy       = "COPY " ascii
        $create     = "CREATE TABLE" ascii nocase
    condition:
        any of ($pg_header, $pg_dump) and 1 of ($copy, $create)
}

rule SQL_Dump_Generic : sql_dump
{
    meta:
        description = "Generic SQL dump structure with repeated INSERT statements"
        severity = "medium"
        author = "voron"
    strings:
        $create     = "CREATE TABLE" ascii nocase
        $insert     = "INSERT INTO" ascii nocase
        $values     = "VALUES" ascii nocase
    condition:
        $create and $insert and $values and #insert >= 5
}

rule Credential_Pair_Email_Secret : credentials_dump
{
    meta:
        description = "Mass email:secret pairs (password or hash dump)"
        severity = "high"
        author = "voron"
    strings:
        $pair = /[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}:[^ \t\r\n]{6,}/ ascii
    condition:
        #pair >= 5
}

rule Bcrypt_Hash_Mass : credentials_dump
{
    meta:
        description = "Multiple bcrypt password hashes"
        severity = "high"
        author = "voron"
    strings:
        $bcrypt = /\$2[aby]\$[0-9]{2}\$[.\/A-Za-z0-9]{53}/ ascii
    condition:
        #bcrypt >= 3
}

rule Argon2_Hash_Mass : credentials_dump
{
    meta:
        description = "Argon2 password hashes"
        severity = "high"
        author = "voron"
    strings:
        $argon2 = /\$argon2(id|i|d)\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+\/]+/ ascii
    condition:
        #argon2 >= 1
}

rule SHA256_Hash_Mass : credentials_dump
{
    meta:
        description = "Multiple 64-hex SHA-256-like hashes"
        severity = "medium"
        author = "voron"
    strings:
        $sha256 = /[a-fA-F0-9]{64}/ ascii
    condition:
        #sha256 >= 5
}

rule DB_Config_Secrets : config_credentials
{
    meta:
        description = "Database connection secrets or URIs"
        severity = "high"
        author = "voron"
    strings:
        $db_password = "DB_PASSWORD=" ascii nocase
        $db_pass     = "DB_PASS=" ascii nocase
        $mongo       = "mongodb+srv://" ascii nocase
        $postgres    = "postgres://" ascii nocase
        $postgresql  = "postgresql://" ascii nocase
        $mysql       = "mysql://" ascii nocase
        $redis       = "redis://" ascii nocase
    condition:
        any of them
}

rule Leak_File_Manifest : leak_manifest
{
    meta:
        description = "Manifest of database-like files alongside leak/database wording"
        severity = "low"
        author = "voron"
    strings:
        $sql        = ".sql" ascii nocase
        $dump       = ".dump" ascii nocase
        $bak        = ".bak" ascii nocase
        $database   = "database" ascii nocase
        $leak       = "leak" ascii nocase
        $dump_word  = "dump" ascii nocase
    condition:
        2 of ($sql, $dump, $bak) and 1 of ($database, $leak, $dump_word)
}
