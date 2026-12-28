-- Recovery codes: self-service password reset with no SMS and no email.
-- The code is generated on the client, shown once, and only its hash is stored.

create extension if not exists pgcrypto;

create table if not exists public.recovery_codes (
  user_id uuid primary key references auth.users(id) on delete cascade,
  code_hash text not null,
  attempts int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);

alter table public.recovery_codes enable row level security;
revoke all on public.recovery_codes from anon, authenticated;

-- store (or replace) the recovery code for the signed-in account
create or replace function public.set_recovery_code(p_code text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare
  v_uid uuid := auth.uid();
  v_code text := upper(btrim(coalesce(p_code, '')));
begin
  if v_uid is null then raise exception 'auth required'; end if;
  if char_length(v_code) < 8 then raise exception 'bad_code_format'; end if;
  insert into recovery_codes (user_id, code_hash, attempts, locked_until)
  values (v_uid, encode(digest(v_code || v_uid::text, 'sha256'), 'hex'), 0, null)
  on conflict (user_id) do update
    set code_hash = excluded.code_hash, attempts = 0, locked_until = null, created_at = now();
end;
$$;

create or replace function public.has_recovery_code()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from recovery_codes where user_id = auth.uid());
$$;

-- reset a password with phone number + recovery code (works signed out)
-- returns: ok | bad_code | no_recovery_code | too_many_attempts | weak_password
create or replace function public.reset_password_with_code(p_phone text, p_code text, p_new_password text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare
  v_digits text := regexp_replace(coalesce(p_phone, ''), '[^0-9]', '', 'g');
  v_code text := regexp_replace(upper(coalesce(p_code, '')), '[^A-Z0-9]', '', 'g');
  v_uid uuid;
  v_rec recovery_codes%rowtype;
begin
  if char_length(coalesce(p_new_password, '')) < 8 then return 'weak_password'; end if;

  if v_digits like '00%' then v_digits := substr(v_digits, 3); end if;
  if char_length(v_digits) = 11 and v_digits like '0%' then v_digits := '20' || substr(v_digits, 2);
  elsif char_length(v_digits) = 10 and v_digits like '1%' then v_digits := '20' || v_digits;
  end if;

  select id into v_uid from auth.users where email = v_digits || '@phone.lamma.app';
  if v_uid is null then return 'bad_code'; end if;

  select * into v_rec from recovery_codes where user_id = v_uid for update;
  if v_rec.user_id is null then return 'no_recovery_code'; end if;

  if v_rec.locked_until is not null and v_rec.locked_until > now() then
    return 'too_many_attempts';
  end if;

  if v_rec.code_hash <> encode(digest(v_code || v_uid::text, 'sha256'), 'hex') then
    update recovery_codes
       set attempts = attempts + 1,
           locked_until = case when attempts + 1 >= 5 then now() + interval '15 minutes' else null end
     where user_id = v_uid;
    return 'bad_code';
  end if;

  update auth.users
     set encrypted_password = crypt(p_new_password, gen_salt('bf', 10)),
         updated_at = now()
   where id = v_uid;

  update recovery_codes
     set attempts = 0, locked_until = null, last_used_at = now()
   where user_id = v_uid;

  return 'ok';
end;
$$;

revoke all on function public.set_recovery_code(text) from public, anon;
revoke all on function public.has_recovery_code() from public, anon;
revoke all on function public.reset_password_with_code(text, text, text) from public;

grant execute on function public.set_recovery_code(text) to authenticated;
grant execute on function public.has_recovery_code() to authenticated;
grant execute on function public.reset_password_with_code(text, text, text) to anon, authenticated;
