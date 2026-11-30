-- Sector Journey Atlas: access control setup for PostgreSQL
-- Run this whole script once on your PostgreSQL database (psql, pgAdmin or DBeaver). It is safe to run again.
-- It creates the user list, the password and session tables, the owner rules and the key that unlocks the portal data.
-- BEFORE YOU RUN IT: put your own details and the portal key in the five lines marked EDIT near the end.
-- The key is not stored in this repository. Once you add it, keep your edited copy private.

-- 1. Tables ------------------------------------------------------------------
create table if not exists atlas_users (
  email         text primary key
                check (email = lower(email) and email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  full_name     text not null check (length(btrim(full_name)) > 0),
  username      text not null unique check (length(btrim(username)) > 0),
  department    text,
  organisation  text,
  contact       text,                       -- phone or other contact details, optional
  role          text not null default 'user' check (role in ('admin','user')),
  active        boolean not null default true,
  is_owner      boolean not null default false,  -- the permanent administrator
  created_at    timestamptz not null default now(),
  created_by    text,
  updated_at    timestamptz not null default now(),
  last_sign_in  timestamptz
);
create unique index if not exists atlas_users_one_owner on atlas_users (is_owner) where is_owner;

-- The key that unlocks the portal data. Only the server reads it.
create table if not exists atlas_secret (
  id  int primary key default 1 check (id = 1),
  k   text not null
);

-- Passwords, stored hashed. A temporary password must be changed at first sign-in.
create table if not exists atlas_passwords (
  email         text primary key references atlas_users(email) on delete cascade on update cascade,
  pw_hash       text not null,
  must_change   boolean not null default true,
  changed_at    timestamptz not null default now(),
  failed        int not null default 0,
  locked_until  timestamptz
);
drop table if exists atlas_codes;

-- Signed-in sessions (the token is stored hashed).
create table if not exists atlas_sessions (
  token_hash  text primary key,
  email       text not null references atlas_users(email) on delete cascade on update cascade,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null
);
create index if not exists atlas_sessions_email on atlas_sessions (email);

-- A record of who changed the user list, and of sign-ins.
create table if not exists atlas_audit (
  id      bigserial primary key,
  at      timestamptz not null default now(),
  actor   text,
  action  text not null,
  target  text,
  detail  text
);

-- 2. Guard rules (enforced inside the database) --------------------------------
-- The server tells the database who is acting (setting atlas.actor). With an actor set,
-- the owner account cannot be demoted, blocked, renamed or removed by anyone.
create or replace function atlas_users_guard() returns trigger
language plpgsql as $$
declare actor text := lower(coalesce(current_setting('atlas.actor', true), ''));
begin
  if tg_op = 'INSERT' then
    new.email := lower(btrim(new.email));
    new.created_at := now(); new.updated_at := now(); new.last_sign_in := null;
    if actor <> '' then new.created_by := actor; new.is_owner := false; end if;
    return new;
  end if;
  if tg_op = 'UPDATE' then
    new.email := lower(btrim(new.email));
    new.updated_at := now(); new.created_at := old.created_at; new.created_by := old.created_by;
    if actor <> '' then
      new.is_owner := old.is_owner;
      if old.is_owner and (new.role <> 'admin' or not new.active or new.email <> old.email) then
        raise exception 'The owner account always stays an active administrator.';
      end if;
      if old.email = actor and (new.role <> old.role or new.active <> old.active or new.email <> old.email) then
        raise exception 'You cannot change your own role, status or email.';
      end if;
    end if;
    return new;
  end if;
  if tg_op = 'DELETE' then
    if actor <> '' then
      if old.is_owner then raise exception 'The owner account cannot be removed.'; end if;
      if old.email = actor then raise exception 'You cannot remove your own account.'; end if;
    end if;
    return old;
  end if;
  return null;
end $$;

drop trigger if exists atlas_users_guard on atlas_users;
create trigger atlas_users_guard before insert or update or delete on atlas_users
for each row execute function atlas_users_guard();

-- A blocked user loses every open session at once.
create or replace function atlas_users_after() returns trigger
language plpgsql as $$
begin
  if not new.active then
    delete from atlas_sessions where email = new.email;
  end if;
  return null;
end $$;
drop trigger if exists atlas_users_after on atlas_users;
create trigger atlas_users_after after update on atlas_users
for each row execute function atlas_users_after();

-- 3. The data key and the owner account ------------------------------------------
do $$
declare
  salt text := replace(gen_random_uuid()::text, '-', '');
  owner_email text := 'PUT-YOUR-EMAIL-HERE';        -- EDIT: your email, lower case
  owner_name  text := 'Your Full Name';             -- EDIT: your name
  owner_user  text := 'admin';                      -- EDIT: your user name
  owner_pass  text := 'PUT-A-TEMPORARY-PASSWORD';   -- EDIT: your first password; you choose a new one at first sign-in
  data_key    text := 'PUT-THE-KEY-HERE';           -- EDIT: the portal key, given to you privately by the administrator
begin
  if owner_email = 'PUT-YOUR-EMAIL-HERE' then
    raise exception 'Edit the five lines marked EDIT in section 3 before running this script.';
  end if;
  if owner_pass like 'PUT-%' or length(owner_pass) < 8 then
    raise exception 'Put a first password of at least 8 characters in the line marked EDIT.';
  end if;
  if data_key like 'PUT-%' or length(data_key) < 40 then
    raise exception 'Put the portal key in the line marked EDIT. Ask the administrator for it.';
  end if;
  insert into atlas_secret (id, k) values (1, data_key) on conflict (id) do update set k = excluded.k;
  if not exists (select 1 from atlas_users where is_owner) then
    insert into atlas_users (email, full_name, username, role, active, is_owner, created_by)
    values (lower(owner_email), owner_name, owner_user, 'admin', true, true, 'setup')
    on conflict (email) do update set role = 'admin', active = true, is_owner = true;
  end if;
  -- The owner password is set only when the owner has none yet. Running the script again never overwrites it.
  insert into atlas_passwords (email, pw_hash, must_change)
  select email, 'sha256$' || salt || '$' || encode(sha256(convert_to(salt || owner_pass, 'UTF8')), 'hex'), true
  from atlas_users where is_owner
  on conflict (email) do nothing;
end $$;

-- Done. Check the result:
select email, full_name, username, role, active, is_owner from atlas_users order by full_name;
