-- New Year shopping list. No login: whoever has the link (with its secret code) can use the list.
-- The table is closed to everyone; the four functions below are the only way in, and each checks the code.
-- Only the SHA-256 of the code is stored. Replace __CODE_SHA256__ when running; never commit the code.
begin;

create table public.nytaar_access (code_hash text primary key);
create table public.nytaar_items (
  id uuid primary key,
  name text not null check (char_length(btrim(name)) between 1 and 80),
  category text not null check (category in ('mad', 'drikke', 'snacks', 'andet')),
  who text not null default '' check (char_length(who) <= 30),
  done boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.nytaar_access enable row level security;
alter table public.nytaar_items enable row level security;
revoke all on public.nytaar_access, public.nytaar_items from anon, authenticated;
insert into public.nytaar_access values ('__CODE_SHA256__');

create function public.nytaar_check(p_code text) returns void
language plpgsql stable security definer set search_path = '' as $$
begin
  if p_code is null or not exists (select 1 from public.nytaar_access
      where code_hash = encode(sha256(convert_to(p_code, 'UTF8')), 'hex')) then
    raise exception 'wrong code' using errcode = '42501';
  end if;
end $$;

create function public.nytaar_list(p_code text) returns setof public.nytaar_items
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.nytaar_check(p_code);
  return query select * from public.nytaar_items order by created_at, id;
end $$;

create function public.nytaar_add(p_code text, p_id uuid, p_name text, p_category text, p_who text, p_done boolean default false)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.nytaar_check(p_code);
  if (select count(*) from public.nytaar_items) >= 300 then raise exception 'list is full'; end if;
  insert into public.nytaar_items (id, name, category, who, done)
  values (p_id, btrim(p_name), p_category, btrim(coalesce(p_who, '')), coalesce(p_done, false))
  on conflict (id) do nothing;
end $$;

create function public.nytaar_done(p_code text, p_id uuid, p_done boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.nytaar_check(p_code);
  update public.nytaar_items set done = p_done where id = p_id;
end $$;

create function public.nytaar_delete(p_code text, p_id uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.nytaar_check(p_code);
  delete from public.nytaar_items where id = p_id;
end $$;

revoke all on function public.nytaar_check(text), public.nytaar_list(text),
  public.nytaar_add(text, uuid, text, text, text, boolean), public.nytaar_done(text, uuid, boolean),
  public.nytaar_delete(text, uuid) from public, anon, authenticated;
grant execute on function public.nytaar_list(text),
  public.nytaar_add(text, uuid, text, text, text, boolean), public.nytaar_done(text, uuid, boolean),
  public.nytaar_delete(text, uuid) to anon, authenticated;

commit;
