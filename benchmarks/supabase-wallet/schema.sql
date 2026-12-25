-- Run once in a clean free-tier Supabase project SQL Editor (default isolation: READ COMMITTED)
create table if not exists public.wireseam_wallets (
  id text primary key,
  balance integer not null default 100
);

-- Vulnerable: read-check-sleep-write under READ COMMITTED (allows concurrent double-debit)
create or replace function public.ws_debit_vulnerable(p_wallet_id text, p_amount integer)
returns boolean
language plpgsql
as $$
declare
  v_balance integer;
begin
  select balance into v_balance
  from public.wireseam_wallets
  where id = p_wallet_id;

  if v_balance is null or v_balance < p_amount then
    return false;
  end if;

  -- Simulates real app latency between read and write
  perform pg_sleep(1.5);

  update public.wireseam_wallets
  set balance = v_balance - p_amount
  where id = p_wallet_id;

  return true;
end;
$$;

-- Fixed: single atomic conditional UPDATE (prevents double-debit under READ COMMITTED)
create or replace function public.ws_debit_fixed(p_wallet_id text, p_amount integer)
returns boolean
language plpgsql
as $$
begin
  update public.wireseam_wallets
  set balance = balance - p_amount
  where id = p_wallet_id and balance >= p_amount;

  return found;
end;
$$;

-- Helper to reset wallet between waves
create or replace function public.ws_reset_wallet(p_wallet_id text, p_balance integer default 100)
returns void
language plpgsql
as $$
begin
  insert into public.wireseam_wallets (id, balance)
  values (p_wallet_id, p_balance)
  on conflict (id) do update set balance = excluded.balance;
end;
$$;