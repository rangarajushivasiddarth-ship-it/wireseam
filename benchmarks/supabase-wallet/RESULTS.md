# Supabase Postgres `READ COMMITTED` Wallet Benchmark

Run against a live free-tier Supabase Postgres project using `wireseam v0.1.3` (`8` concurrent requests, `1` wave).

| Mode | Exit Code | Duration | Result | Wave Spread | Receipt SHA-256 |
| --- | --- | --- | --- | --- | --- |
| Vulnerable (`ws_debit_vulnerable`, `pg_sleep(1.5)`) | `1` | `2511ms` | `8/8` succeeded (`HTTP 200 x8`) | `0.415ms` | `9f6a5993f209c70594ac9ef394a80b3fd207d2b10935c4d5f6e01079be7c72c5` |
| Fixed (`ws_debit_fixed`, atomic `UPDATE`) | `0` | `623ms` | `1/8` succeeded (`HTTP 200 x1, 409 x7`) | `0.567ms` | `bf873310c98175a8bd119b8bbe42d1da073cd8b74651800c270de602a00e3daa` |