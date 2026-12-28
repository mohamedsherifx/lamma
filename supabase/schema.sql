-- لمّة (Lamma) — schema, RLS and functions
-- Private messaging between friends: 1:1 chats, groups, text + images.

create extension if not exists pgcrypto;

-- clean rebuild (fresh project, no data)
drop table if exists public.messages cascade;
drop table if exists public.room_members cascade;
drop table if exists public.invites cascade;
drop table if exists public.rooms cascade;
drop table if exists public.profiles cascade;

-- ---------------------------------------------------------------- tables

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null check (char_length(btrim(display_name)) between 1 and 40),
  created_at timestamptz not null default now()
);

create table public.rooms (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('direct', 'group')),
  name text check (name is null or char_length(btrim(name)) between 1 and 60),
  direct_key text unique,
  created_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  constraint room_shape check (
    (kind = 'group' and name is not null and direct_key is null)
    or (kind = 'direct' and name is null and direct_key is not null)
  )
);

-- invite codes live here and are never readable by clients
create table public.invites (
  code text primary key,
  user_id uuid unique references public.profiles(id) on delete cascade,
  room_id uuid references public.rooms(id) on delete cascade,
  created_at timestamptz not null default now(),
  constraint invite_target check ((user_id is null) <> (room_id is null))
);

create table public.room_members (
  room_id uuid not null references public.rooms(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  joined_at timestamptz not null default now(),
  last_read_at timestamptz not null default now(),
  primary key (room_id, user_id)
);
create index room_members_user_idx on public.room_members (user_id);

create table public.messages (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.rooms(id) on delete cascade,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  body text,
  image_path text,
  created_at timestamptz not null default now(),
  constraint message_not_empty check (
    coalesce(btrim(body), '') <> '' or image_path is not null
  )
);
create index messages_room_time_idx on public.messages (room_id, created_at desc);

alter table public.profiles enable row level security;
alter table public.rooms enable row level security;
alter table public.invites enable row level security;
alter table public.room_members enable row level security;
alter table public.messages enable row level security;

-- ------------------------------------------------------------- helpers

create or replace function public.shares_room(p_a uuid, p_b uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from room_members x join room_members y using (room_id)
    where x.user_id = p_a and y.user_id = p_b
  );
$$;

create or replace function public.is_member(p_room uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from room_members where room_id = p_room and user_id = auth.uid()
  );
$$;

create or replace function public.try_uuid(p text)
returns uuid language plpgsql immutable as $$
begin
  return p::uuid;
exception when others then
  return null;
end;
$$;

-- every profile gets a personal invite code
create or replace function public.profiles_after_insert()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into invites (code, user_id)
  values (substr(replace(gen_random_uuid()::text, '-', ''), 1, 8), new.id)
  on conflict do nothing;
  return new;
end;
$$;

create trigger profiles_after_insert_trg
after insert on public.profiles
for each row execute function public.profiles_after_insert();

-- ------------------------------------------------------------- policies

create policy profiles_read on public.profiles
  for select to authenticated
  using (id = auth.uid() or public.shares_room(auth.uid(), id));

create policy profiles_insert_self on public.profiles
  for insert to authenticated
  with check (id = auth.uid());

create policy profiles_update_self on public.profiles
  for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());

create policy room_members_read on public.room_members
  for select to authenticated
  using (public.is_member(room_id));

create policy room_members_touch_self on public.room_members
  for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

create policy messages_read on public.messages
  for select to authenticated
  using (public.is_member(room_id));

create policy messages_insert on public.messages
  for insert to authenticated
  with check (public.is_member(room_id) and sender_id = auth.uid());

-- invites: no policies at all, and no table privileges (definer functions only)

-- --------------------------------------------------------- privileges

revoke all on public.profiles from anon, authenticated;
revoke all on public.rooms from anon, authenticated;
revoke all on public.invites from anon, authenticated;
revoke all on public.room_members from anon, authenticated;
revoke all on public.messages from anon, authenticated;

grant select on public.profiles to authenticated;
grant insert (id, display_name) on public.profiles to authenticated;
grant update (display_name) on public.profiles to authenticated;

grant select on public.room_members to authenticated;
grant update (last_read_at) on public.room_members to authenticated;

grant select, insert on public.messages to authenticated;

-- ------------------------------------------------------------- functions

create or replace function public.my_invite_code()
returns text language plpgsql security definer set search_path = public as $$
declare v_code text;
begin
  if auth.uid() is null then raise exception 'auth required'; end if;
  select code into v_code from invites where user_id = auth.uid();
  if v_code is null then
    insert into invites (code, user_id)
    values (substr(replace(gen_random_uuid()::text, '-', ''), 1, 8), auth.uid())
    returning code into v_code;
  end if;
  return v_code;
end;
$$;

create or replace function public.create_group(p_name text)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  v_name text := btrim(coalesce(p_name, ''));
  v_room uuid;
begin
  if auth.uid() is null then raise exception 'auth required'; end if;
  if char_length(v_name) < 1 or char_length(v_name) > 60 then
    raise exception 'bad_name';
  end if;
  insert into rooms (kind, name, created_by)
  values ('group', v_name, auth.uid())
  returning id into v_room;
  insert into invites (code, room_id)
  values (substr(replace(gen_random_uuid()::text, '-', ''), 1, 8), v_room);
  insert into room_members (room_id, user_id) values (v_room, auth.uid());
  return v_room;
end;
$$;

create or replace function public.join_with_code(p_code text)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  v_code text := lower(btrim(coalesce(p_code, '')));
  v_room uuid;
  v_other uuid;
  v_key text;
begin
  if auth.uid() is null then raise exception 'auth required'; end if;
  if v_code = '' then raise exception 'code_not_found'; end if;

  -- group invite
  select room_id into v_room from invites where code = v_code and room_id is not null;
  if v_room is not null then
    insert into room_members (room_id, user_id) values (v_room, auth.uid())
    on conflict do nothing;
    return v_room;
  end if;

  -- personal invite: opens (or reuses) a 1:1 room
  select user_id into v_other from invites where code = v_code and user_id is not null;
  if v_other is null then raise exception 'code_not_found'; end if;
  if v_other = auth.uid() then raise exception 'own_code'; end if;

  v_key := least(auth.uid()::text, v_other::text) || ':' || greatest(auth.uid()::text, v_other::text);
  insert into rooms (kind, direct_key, created_by)
  values ('direct', v_key, auth.uid())
  on conflict (direct_key) do update set direct_key = excluded.direct_key
  returning id into v_room;

  insert into room_members (room_id, user_id) values (v_room, auth.uid()), (v_room, v_other)
  on conflict do nothing;

  return v_room;
end;
$$;

create or replace function public.room_overview()
returns table (
  room_id uuid,
  kind text,
  title text,
  invite_code text,
  member_ids uuid[],
  member_names text[],
  last_body text,
  last_has_image boolean,
  last_at timestamptz,
  last_sender_id uuid,
  last_sender_name text,
  unread int
)
language sql stable security definer set search_path = public as $$
  with mine as (
    select m.room_id, m.last_read_at
    from room_members m
    where m.user_id = auth.uid()
  ),
  mem as (
    select rm.room_id,
           array_agg(rm.user_id order by p.display_name) as ids,
           array_agg(p.display_name order by p.display_name) as names
    from room_members rm
    join profiles p on p.id = rm.user_id
    where rm.room_id in (select room_id from mine)
    group by rm.room_id
  ),
  lm as (
    select distinct on (ms.room_id)
           ms.room_id, ms.body, (ms.image_path is not null) as has_img,
           ms.created_at, ms.sender_id, p.display_name as sender_name
    from messages ms
    join profiles p on p.id = ms.sender_id
    where ms.room_id in (select room_id from mine)
    order by ms.room_id, ms.created_at desc
  ),
  un as (
    select ms.room_id, count(*)::int as cnt
    from messages ms
    join mine mi on mi.room_id = ms.room_id
    where ms.created_at > mi.last_read_at and ms.sender_id <> auth.uid()
    group by ms.room_id
  ),
  codes as (
    select i.room_id, i.code from invites i where i.room_id is not null
  )
  select mi.room_id,
         r.kind,
         case when r.kind = 'group' then r.name else null end as title,
         c.code,
         coalesce(mem.ids, '{}'::uuid[]),
         coalesce(mem.names, '{}'::text[]),
         lm.body,
         coalesce(lm.has_img, false),
         lm.created_at,
         lm.sender_id,
         lm.sender_name,
         coalesce(un.cnt, 0)
  from mine mi
  join rooms r on r.id = mi.room_id
  left join mem on mem.room_id = mi.room_id
  left join lm on lm.room_id = mi.room_id
  left join un on un.room_id = mi.room_id
  left join codes c on c.room_id = mi.room_id
  order by lm.created_at desc nulls last;
$$;

revoke all on function public.shares_room(uuid, uuid) from public, anon;
revoke all on function public.is_member(uuid) from public, anon;
revoke all on function public.my_invite_code() from public, anon;
revoke all on function public.create_group(text) from public, anon;
revoke all on function public.join_with_code(text) from public, anon;
revoke all on function public.room_overview() from public, anon;

grant execute on function public.shares_room(uuid, uuid) to authenticated;
grant execute on function public.is_member(uuid) to authenticated;
grant execute on function public.my_invite_code() to authenticated;
grant execute on function public.create_group(text) to authenticated;
grant execute on function public.join_with_code(text) to authenticated;
grant execute on function public.room_overview() to authenticated;

-- --------------------------------------------------------------- realtime

do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'messages'
  ) then
    alter publication supabase_realtime add table public.messages;
  end if;
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'room_members'
  ) then
    alter publication supabase_realtime add table public.room_members;
  end if;
end;
$$;

alter table public.messages replica identity full;

-- ---------------------------------------------------------------- storage

insert into storage.buckets (id, name, public, file_size_limit)
values ('chat-images', 'chat-images', false, 10485760)
on conflict (id) do nothing;

drop policy if exists chat_images_read on storage.objects;
create policy chat_images_read on storage.objects
  for select to authenticated
  using (bucket_id = 'chat-images' and public.is_member(public.try_uuid((storage.foldername(name))[1])));

drop policy if exists chat_images_insert on storage.objects;
create policy chat_images_insert on storage.objects
  for insert to authenticated
  with check (bucket_id = 'chat-images' and public.is_member(public.try_uuid((storage.foldername(name))[1])));
