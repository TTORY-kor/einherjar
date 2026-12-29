-- 에인헤랴르 체험 서버. Supabase의 SQL Editor에 전부 붙여 넣고 Run을 누르면 끝납니다.
-- 여러 번 실행해도 됩니다. 이미 있는 계정과 글은 지워지지 않습니다.
-- 만드는 것은 모두 ein_ 으로 시작하고, 다른 표는 건드리지 않습니다.
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

create table if not exists ein_user(
  id text primary key, name text not null unique, pw text not null,
  role text not null default 'runner' check (role in ('runner','master','admin')),
  house text not null, blocked boolean not null default false,
  me jsonb not null default '{}', fails int not null default 0, wait timestamptz,
  made timestamptz not null default now(), seen timestamptz not null default now());
-- 아이디(@ 뒤에 쓰는 것)와 캐릭터 이름은 따로 둡니다. 마스토돈 아이디와 같은 규칙입니다
alter table ein_user add column if not exists acct text;
create unique index if not exists ein_user_acct on ein_user(lower(acct));
create table if not exists ein_token(h text primary key, uid text not null references ein_user(id) on delete cascade, at timestamptz not null default now());
create table if not exists ein_cell(k text primary key, v jsonb, seq bigint not null, own text, aud text[]);
create index if not exists ein_cell_seq on ein_cell(seq);
create table if not exists ein_here(uid text primary key references ein_user(id) on delete cascade, room text, x int, y int, em text, say text, sid bigint, at timestamptz not null default now());
create table if not exists ein_set(one boolean primary key default true check (one), open boolean not null default true, code text not null default '', epoch int not null default 1);
alter table ein_set add column if not exists nxt bigint;
alter table ein_set add column if not exists bk text not null default '';
alter table ein_set add column if not exists bkat timestamptz;
create table if not exists ein_tx(id bigserial primary key, uid text not null references ein_user(id) on delete cascade, cid text not null, at timestamptz not null, kind text not null, txt text not null, n int not null, bal int not null, item text not null default '', q int not null default 0, oth text not null default '', unique(uid,cid));
insert into ein_set default values on conflict do nothing;
create sequence if not exists ein_seq;
-- 그림. 글과 따로 두고, 보는 사람이 필요할 때만 가져갑니다. 한 장 280,000자(약 200KB), 한 사람 100장, 모두 합쳐 300MB까지입니다
create table if not exists ein_img(id text primary key, uid text not null references ein_user(id) on delete cascade, at timestamptz not null default now(), d text not null);
create index if not exists ein_img_uid on ein_img(uid);

-- 표는 아무도 직접 읽거나 쓸 수 없습니다. 아래 함수로만 드나듭니다.
alter table ein_user enable row level security; alter table ein_token enable row level security;
alter table ein_cell enable row level security; alter table ein_here enable row level security; alter table ein_set enable row level security; alter table ein_tx enable row level security; alter table ein_img enable row level security;
revoke all on ein_img, ein_tx, ein_user, ein_token, ein_cell, ein_here, ein_set from public, anon, authenticated;
revoke all on sequence ein_seq, ein_tx_id_seq from public, anon, authenticated;

create or replace function ein_x_who(t text) returns ein_user language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user; begin
  select a.* into u from ein_user a join ein_token b on b.uid = a.id where b.h = encode(digest(coalesce(t,''),'sha256'),'hex') and b.at > now() - interval '60 days';
  if u.id is null then raise exception 'login'; end if;
  if u.blocked then raise exception 'blocked'; end if;
  return u; end $$;

create or replace function ein_x_cell(k0 text, v0 jsonb, own0 text, aud0 text[]) returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  insert into ein_cell(k,v,seq,own,aud) values (k0,v0,nextval('ein_seq'),own0,aud0)
  on conflict (k) do update set v = excluded.v, seq = excluded.seq;
end $$;

create or replace function ein_x_mem(i text) returns void language sql security definer set search_path = public, extensions as $$
  select ein_x_cell('mem/'||id, jsonb_build_object('name',name,'acct',acct,'role',role,'house',house,'blocked',blocked), id, null) from ein_user where id = i $$;

create or replace function ein_x_token(i text) returns text language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(gen_random_bytes(32),'hex'); begin
  delete from ein_token where at < now() - interval '60 days';
  insert into ein_token(h,uid) values (encode(digest(t,'sha256'),'hex'), i); return t; end $$;

-- 가입할 수 있는지, 첫 계정인지 알려 줍니다
create or replace function ein_info() returns jsonb language sql security definer set search_path = public, extensions as $$
  select jsonb_build_object('v',5,'open',open,'code',code<>'','first',not exists(select 1 from ein_user),'phase',(select v from ein_cell where k = 'ph/0')) from ein_set $$;

-- 아이디를 쓸 수 있는지 봅니다. 남의 캐릭터 이름과도 겹치지 않아야 합니다
create or replace function ein_x_acct(ac text, i text) returns text language plpgsql security definer set search_path = public, extensions as $$
begin
  ac := lower(trim(leading '@' from trim(coalesce(ac,''))));
  if ac !~ '^[a-z0-9_]{3,30}$' or ac in ('einherjar','system','story','admin','runner') or ac ~ '^runner[0-9]+$' then raise exception 'acct'; end if;
  if exists(select 1 from ein_user where id <> i and (lower(acct) = ac or lower(name) = ac)) then raise exception 'actk'; end if;
  return ac; end $$;

-- 가입. 맨 처음 만든 계정이 관리자가 됩니다
drop function if exists ein_join(text,text,text,text);
create or replace function ein_join(n text, p text, ho text, c text default '', ac text default '') returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare s ein_set; i text := encode(gen_random_bytes(5),'hex'); f boolean; begin
  perform pg_advisory_xact_lock(7701); select * into s from ein_set; f := not exists(select 1 from ein_user);
  n := regexp_replace(trim(coalesce(n,'')),'\s+',' ','g');
  if not s.open and not f then raise exception 'closed'; end if;
  if s.code <> '' and s.code <> trim(coalesce(c,'')) and not f then raise exception 'code'; end if;
  if char_length(n) not between 1 and 10 or n !~ '^[0-9A-Za-z가-힣 _.-]+$' or n ~ '^(러너 ?[0-9]+|총괄|시스템|스토리|운영진|관리자|나|방문자)$' then raise exception 'name'; end if;
  if char_length(coalesce(p,'')) not between 6 and 60 then raise exception 'pw'; end if;
  if ho not in ('그리핀도르','슬리데린','후플푸프','래번클로') then raise exception 'house'; end if;
  if exists(select 1 from ein_user where lower(name) = lower(n) or lower(acct) = lower(n)) then raise exception 'taken'; end if;
  if coalesce(ac,'') <> '' then ac := ein_x_acct(ac,''); else ac := null; end if;
  if (select count(*) from ein_user) >= 200 then raise exception 'closed'; end if;
  insert into ein_user(id,name,acct,pw,role,house) values (i,n,ac,crypt(p,gen_salt('bf',8)),case when f then 'admin' else 'runner' end,ho);
  perform ein_x_mem(i);
  return jsonb_build_object('t',ein_x_token(i),'id',i); end $$;

create or replace function ein_login(n text, p text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user; begin
  n := lower(regexp_replace(trim(leading '@' from trim(coalesce(n,''))),'\s+',' ','g'));
  select * into u from ein_user where lower(acct) = n or lower(name) = n order by (lower(acct) = n) desc nulls last limit 1 for update;
  if u.id is null then return jsonb_build_object('e','wrong'); end if;
  if u.wait > now() then return jsonb_build_object('e','wait'); end if;
  if u.pw <> crypt(coalesce(p,''),u.pw) then
    update ein_user set fails = case when fails >= 4 then 0 else fails+1 end, wait = case when fails >= 4 then now() + interval '3 minutes' else null end where id = u.id;
    return jsonb_build_object('e','wrong'); end if;
  if u.blocked then return jsonb_build_object('e','blocked'); end if;
  update ein_user set fails = 0, wait = null, seen = now() where id = u.id;
  return jsonb_build_object('t',ein_x_token(u.id),'id',u.id); end $$;

-- 아이디가 없던 계정은 스스로 한 번 정합니다. 그 뒤에는 관리자만 바꿉니다
create or replace function ein_acct(t text, ac text) returns void language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); begin
  perform pg_advisory_xact_lock(7701); if u.acct is not null then raise exception 'no'; end if;
  update ein_user set acct = ein_x_acct(ac,u.id) where id = u.id; perform pg_advisory_xact_lock(7702); perform ein_x_mem(u.id); end $$;

create or replace function ein_logout(t text) returns void language sql security definer set search_path = public, extensions as $$
  delete from ein_token where h = encode(digest(coalesce(t,''),'sha256'),'hex') $$;

-- 예약 글. 운영진만 볼 수 있는 곳(sc/)에 두었다가, 시간이 되면 서버가 타임라인으로 옮깁니다
create or replace function ein_x_nxt() returns void language sql security definer set search_path = public, extensions as $$
  update ein_set set nxt = (select min((v->>'nx')::bigint) from ein_cell where k like 'sc/%' and v is not null and coalesce(v->>'off','0') <> '1' and (v->>'n')::int < jsonb_array_length(v->'L')) where one $$;

create or replace function ein_x_due() returns void language plpgsql security definer set search_path = public, extensions as $$
declare c record; v0 jsonb; w bigint := (extract(epoch from clock_timestamp())*1000)::bigint; nx bigint; n int; len int; step bigint; gap bigint; ph int; tid text; z int := 0; i text; begin
  perform pg_advisory_xact_lock(7702);
  select v::text::int into ph from ein_cell where k = 'ph/0' and v is not null;
  for c in select * from ein_cell where k like 'sc/%' and v is not null and coalesce(v->>'off','0') <> '1' and (v->>'n')::int < jsonb_array_length(v->'L') and (v->>'nx')::bigint <= w order by (v->>'nx')::bigint loop
    v0 := c.v; i := substr(c.k,4); nx := (v0->>'nx')::bigint; n := (v0->>'n')::int; len := jsonb_array_length(v0->'L'); gap := (v0->>'g')::bigint*1000; tid := v0->>'tid';
    step := case v0->>'rp' when 'day' then 86400000 when 'week' then 604800000 else 0 end;
    if step > 0 and n = 0 and w - nx >= step then nx := nx + ((w-nx)/step)*step; end if;
    while n < len and nx <= w and z < 200 loop
      if n > 0 and v0->>'th' = '1' then
        if not exists(select 1 from ein_cell where k = 'toot/'||tid and v is not null) then v0 := v0 || '{"off":1}'; exit; end if;
        perform ein_x_cell('re/'||tid||'/'||nx, jsonb_build_array(v0->>'h',v0->'L'->>n,0,nx,0,0,case when n > 1 then 'r'||(v0->>'la') else '' end,'[]'::jsonb), c.own, null);
      else
        if n = 0 then tid := 'm'||nx||i; end if;
        perform ein_x_cell('toot/'||case when n = 0 then tid else 'm'||nx||i end, jsonb_build_object('p',coalesce(ph,(v0->>'p')::int),'x',v0->'L'->>n,'at',nx,'h',v0->>'h'), c.own, null);
      end if;
      v0 := v0 || jsonb_build_object('la',nx,'tid',tid); n := n+1; z := z+1; nx := nx + gap;
      if n = len and step > 0 then nx := (v0->>'s')::bigint; nx := nx + greatest(1,((w-nx)/step)+1)*step; v0 := v0 || jsonb_build_object('s',nx); n := 0; end if;
    end loop;
    perform ein_x_cell(c.k, v0 || jsonb_build_object('nx',nx,'n',n), c.own, null);
  end loop;
  perform ein_x_nxt(); end $$;

-- 새로 바뀐 것만 가져옵니다. 우편과 문의와 메모는 볼 수 있는 사람에게만 갑니다
create or replace function ein_pull(t text, since bigint, full0 boolean default false) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); st boolean := u.role <> 'runner'; c jsonb; m bigint; begin
  if (select nxt from ein_set) <= extract(epoch from now())*1000 then perform ein_x_due(); end if;
  if u.seen < now() - interval '1 minute' then update ein_user set seen = now() where id = u.id; end if;
  select coalesce(jsonb_agg(jsonb_build_array(k,v,seq) order by seq),'[]'), max(seq) into c, m from ein_cell
    where seq > since and (since > 0 or v is not null) and (aud is null or 'u:'||u.id = any(aud) or (st and 'ein' = any(aud)));
  return jsonb_build_object('c',c,'s',greatest(coalesce(m,0),since),'e',(select epoch from ein_set),'id',u.id,'name',u.name,'role',u.role,'house',u.house) || case when full0 then jsonb_build_object('me',u.me) else '{}' end; end $$;

create or replace function ein_save(t text, b jsonb) returns void language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); begin
  if length(b::text) > 200000 then raise exception 'big'; end if; update ein_user set me = b where id = u.id; end $$;

-- 거래 내역. 룬 조각과 물건이 오갈 때마다 한 줄씩 남깁니다. 고치거나 지우는 길은 없습니다
create or replace function ein_tx(t text, rows jsonb) returns void language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); begin
  if jsonb_typeof(rows) <> 'array' or jsonb_array_length(rows) > 100 or length(rows::text) > 40000 then raise exception 'big'; end if;
  if (select count(*) from ein_tx where uid = u.id and at > now() - interval '1 hour') > 3000 then raise exception 'big'; end if;
  insert into ein_tx(uid,cid,at,kind,txt,n,bal,item,q,oth)
    select u.id, left(r->>0,40), least(now(), greatest(now() - interval '7 days', to_timestamp((r->>1)::bigint/1000.0))), left(r->>2,10), left(coalesce(r->>3,''),120), (r->>4)::int, (r->>5)::int, left(coalesce(r->>6,''),40), coalesce((r->>7)::int,0), left(coalesce(r->>8,''),20)
    from jsonb_array_elements(rows) r on conflict (uid,cid) do nothing; end $$;

create or replace function ein_img_put(t text, d0 text) returns text language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); i text := encode(gen_random_bytes(9),'hex'); begin
  if length(d0) > 280000 then raise exception 'big'; end if;
  if d0 !~ '^data:image/(webp|jpeg|png);base64,' or substr(d0,strpos(d0,',')+1) ~ '[^A-Za-z0-9+/=]' then raise exception 'no'; end if;
  perform pg_advisory_xact_lock(7703);
  if (select count(*) from ein_img where uid = u.id) >= 100 then raise exception 'imgn'; end if;
  if pg_total_relation_size('ein_img') > 300000000 then raise exception 'imgs'; end if;
  insert into ein_img(id,uid,d) values (i,u.id,d0); return i; end $$;

create or replace function ein_img(t text, i text) returns text language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); begin return (select d from ein_img where id = i); end $$;

-- 구글 시트 백업. 관리자가 만든 열쇠가 있어야만 읽을 수 있고, 우편 내용과 비밀번호는 내보내지 않습니다
-- 시트가 이미 가져간 거래 내역은 30일 뒤에 여기서 지워 사이트를 가볍게 둡니다
create or replace function ein_backup(key text, a bigint default 0, o bigint default 0) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare s ein_set; begin
  select * into s from ein_set; if s.bk = '' or s.bk <> encode(digest(coalesce(key,''),'sha256'),'hex') then raise exception 'key'; end if;
  delete from ein_tx where id <= a and at < now() - interval '30 days'; update ein_set set bkat = now() where one;
  return jsonb_build_object(
    'tx',(select coalesce(jsonb_agg(jsonb_build_array(x.id,round(extract(epoch from x.at)*1000),u.name,x.kind,x.txt,x.n,x.bal,x.item,x.q,x.oth) order by x.id),'[]') from (select * from ein_tx where id > a order by id limit 2000) x join ein_user u on u.id = x.uid),
    'ol',(select coalesce(jsonb_agg(jsonb_build_array(x.seq,x.v->3,coalesce(u.name,''),x.v->2,x.v->>1) order by x.seq),'[]') from (select * from ein_cell where k like 'ol/%' and v is not null and seq > o order by seq limit 2000) x left join ein_user u on 'u:'||u.id = x.v->>0),
    'users',(select coalesce(jsonb_agg(jsonb_build_array(u.name,u.role,u.house,coalesce(u.me->>'coin','0'),coalesce(u.me->>'bagt',''),coalesce(p.c,0),coalesce(p.d,0),p.l,round(extract(epoch from u.seen)*1000),u.blocked) order by u.name),'[]') from ein_user u left join (
      select h, count(*) c, count(*) filter (where w > extract(epoch from now())*1000 - 172800000) d, max(w) l from (
        select v->>'h' h, (v->>'at')::numeric w from ein_cell where k like 'toot/%' and v is not null union all select v->>0, (v->>3)::numeric from ein_cell where k like 're/%' and v is not null) z group by h) p on p.h = 'u:'||u.id),
    'sc',(select coalesce(jsonb_agg(jsonb_build_array(v->'nx',v->>'h',v->'n',jsonb_array_length(v->'L'),v->>'rp',coalesce(v->>'off','0'),(select string_agg(e,E'\n\n') from jsonb_array_elements_text(v->'L') e)) order by v->'nx'),'[]') from ein_cell where k like 'sc/%' and v is not null)); end $$;

-- 쓰기. ops = [{k:열쇠, v:값(없으면 지움), d:더할 수}]
create or replace function ein_put(t text, ops jsonb) returns void language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); st boolean := u.role <> 'runner'; me text := 'u:'||u.id; o jsonb; k0 text; v0 jsonb; q text[]; kd text; c ein_cell; ok boolean; a text[]; h0 text; begin
  if jsonb_typeof(ops) <> 'array' or jsonb_array_length(ops) > 60 or length(ops::text) > 60000 then raise exception 'big'; end if;
  perform pg_advisory_xact_lock(7702);
  for o in select * from jsonb_array_elements(ops) loop
    k0 := o->>'k'; v0 := nullif(o->'v','null'::jsonb); q := string_to_array(k0,'/'); kd := q[1]; a := null; ok := false; c := null;
    if k0 is null or length(k0) > 120 or k0 !~ '^[0-9A-Za-z가-힣_|:./ -]+$' then raise exception 'no'; end if;
    select * into c from ein_cell where k = k0;
    if kd in ('toot','re') then
      h0 := case when kd = 'toot' then v0->>'h' else v0->>0 end;
      ok := case when c.k is null then v0 is not null and (h0 = me or (st and h0 = 'ein')) else (c.own = u.id or st) and (v0 is null or h0 = case when kd='toot' then c.v->>'h' else c.v->>0 end) end;
    elsif kd = 'say' then
      ok := c.k is null and (st or (v0->>0 = 'a' and v0->>1 = u.name));
    elsif kd = 'dm' then
      a := string_to_array(regexp_replace(q[2],'^o:',''),'|');
      ok := c.k is null and array_length(a,1) = 2 and ((v0->>0 = me and me = any(a)) or (st and v0->>0 = 'ein' and 'ein' = any(a)));
    elsif kd = 'ask' then a := array[me,'ein']; ok := c.k is null and v0->>'who' = me;
    elsif kd = 'fv' then ok := q[3] = u.id;
    elsif kd = 'lk' then ok := q[2] = u.id;
    elsif kd = 'qa' then ok := q[2] = u.id and (v0 is null or length(coalesce(v0->>'x','')) <= 400);
    elsif kd = 'pf' then ok := q[2] = u.id and array_length(q,1) = 2 and (v0 is null or length(v0::text) < 20000);
    elsif kd = 'rl' then ok := q[2] = u.id and (v0 is null or length(v0::text) < 600);
    elsif kd = 'dc' then ok := st and q[2] in ('n','r','w','s') and array_length(q,1) = 2;
    elsif kd = 'jn' then ok := q[3] = u.name;
    elsif kd = 'sold' then ok := o ? 'd' and (o->>'d')::int = 1;
    elsif kd in ('hp','bs','st','room','gone','pd','fq','sp','goods','wx','qo','qt') then ok := st;
    elsif kd = 'ph' then ok := u.role = 'admin' and k0 = 'ph/0' and v0::text in ('0','1','2','3');
    elsif kd = 'ol' then a := array['ein']; ok := st and c.k is null and v0->>0 = me;
    elsif kd = 'sc' then a := array['ein'];
      ok := st and (v0 is null or (q[2] ~ '^[a-z0-9]{1,24}$' and v0->>'h' in ('ein','sys','sto') and jsonb_typeof(v0->'L') = 'array' and jsonb_array_length(v0->'L') between 1 and 60 and v0->>'nx' ~ '^[0-9]{13}$' and v0->>'s' ~ '^[0-9]{13}$' and v0->>'p' ~ '^[0-3]$' and (v0->>'g')::int between 5 and 86400 and v0->>'rp' in ('','day','week')
        and not exists(select 1 from jsonb_array_elements(v0->'L') e where jsonb_typeof(e) <> 'string' or char_length(e#>>'{}') not between 1 and 2000)
        and (c.v is not null or (select count(*) from ein_cell where k like 'sc/%' and v is not null) < 100)));
      -- 몇 번째까지 올렸는지는 서버가 적은 값만 믿습니다
      if v0 is not null then v0 := v0 - 'n' - 'la' - 'tid' || jsonb_build_object('n',coalesce((c.v->>'n')::int,0)) || case when c.v ? 'la' then jsonb_build_object('la',c.v->'la','tid',c.v->'tid') else '{}' end; end if;
    elsif kd = 'memo' then ok := st; a := array['ein'];
    elsif kd = 'an' then ok := st; select aud into a from ein_cell where k = 'ask/'||q[2]; a := coalesce(a,array['ein']);
    elsif kd = 'pay' then ok := st and c.k is null; a := array['u:'||q[2],'ein'];
    end if;
    if ok is not true then raise exception 'no'; end if;
    if o ? 'd' then
      if kd not in ('sold') then raise exception 'no'; end if;
      v0 := to_jsonb(coalesce((c.v)::text::int,0) + (o->>'d')::int);
    end if;
    if c.k is null and v0 is null then continue; end if;
    -- 글을 지우면 그 글에 붙은 그림도 지웁니다
    if v0 is null and kd in ('toot','re') then
      delete from ein_img where uid = c.own and id in (select jsonb_array_elements_text(z) from (select case when kd = 'toot' then c.v->'im' else c.v->9 end z) y where jsonb_typeof(z) = 'array');
    end if;
    perform ein_x_cell(k0, v0, u.id, a);
    if kd = 'sc' then perform ein_x_nxt(); end if;
  end loop; end $$;

-- 주사위는 서버가 굴립니다. 공격이고 자동 계산이면 보스 피해까지 한 번에 적습니다
create or replace function ein_roll(t text, rm text, kind text, tn int, raid boolean) returns int language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); n int := 1 + (('x'||encode(gen_random_bytes(4),'hex'))::bit(32)::bigint % 100)::int; hit boolean; d int; begin
  if rm !~ '^[a-z0-9]{1,30}$' or length(kind) > 12 then raise exception 'no'; end if;
  if (select count(*) from ein_cell where own = u.id and k like 'say/%' and k like 'say/'||rm||'/%') > 2000 then raise exception 'big'; end if;
  perform pg_advisory_xact_lock(7702);
  hit := raid and kind = '공격' and coalesce((select v::text from ein_cell where k = 'bs/'||rm||'/dm'),'0') <> '1';
  perform ein_x_cell('say/'||rm||'/'||to_char(clock_timestamp(),'YYYYMMDDHH24MISSUS')||u.id, jsonb_build_array('d',u.name,kind,n,case when hit then n else 0 end), u.id, null);
  if raid then perform ein_x_cell('ac/'||rm||'/'||u.name, jsonb_build_array(kind,n,tn), u.id, null); end if;
  if hit then select coalesce((select v::text::int from ein_cell where k = 'bs/'||rm||'/dg'),0) into d; perform ein_x_cell('bs/'||rm||'/dg', to_jsonb(d+n), u.id, null); end if;
  return n; end $$;

-- 기숙사. 내 자리를 알리고 같은 방 사람을 받아 옵니다
create or replace function ein_dorm(t text, rm text, b jsonb) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); begin
  if b is not null then
    insert into ein_here(uid,room,x,y,em,say,sid,at) values (u.id,left(rm,20),(b->>'x')::int,(b->>'y')::int,left(coalesce(b->>'em',''),2),left(coalesce(b->>'say',''),60),(b->>'sid')::bigint,now())
    on conflict (uid) do update set room=excluded.room,x=excluded.x,y=excluded.y,em=excluded.em,say=excluded.say,sid=excluded.sid,at=now();
  end if;
  return (select coalesce(jsonb_agg(jsonb_build_object('id',uid,'x',x,'y',y,'em',em,'say',say,'sid',sid)),'[]') from ein_here where room = rm and uid <> u.id and at > now() - interval '12 seconds'); end $$;

-- 관리자 창
create or replace function ein_admin(t text, act text, a text default '', b text default '') returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); x ein_user; k0 text; begin
  if u.role <> 'admin' then raise exception 'no'; end if;
  if act in ('role','block','pw','acct') then
    perform pg_advisory_xact_lock(7701); select * into x from ein_user where id = a; if x.id is null then raise exception 'no'; end if;
    if x.role = 'admin' and ((act = 'role' and b <> 'admin') or act = 'block') and (select count(*) from ein_user where role = 'admin' and not blocked) <= 1 then raise exception 'last'; end if;
    if act = 'role' then update ein_user set role = b where id = a;
    elsif act = 'acct' then update ein_user set acct = ein_x_acct(b,a) where id = a;
    elsif act = 'block' then update ein_user set blocked = (b = '1') where id = a; if b = '1' then delete from ein_here where uid = a; end if;
    else if char_length(b) not between 6 and 60 then raise exception 'pw'; end if; update ein_user set pw = crypt(b,gen_salt('bf',8)), fails = 0, wait = null where id = a; delete from ein_token where uid = a and a <> u.id; end if;
    perform pg_advisory_xact_lock(7702); perform ein_x_mem(a);
  elsif act = 'open' then update ein_set set open = (b = '1') where one;
  elsif act = 'code' then update ein_set set code = left(trim(b),30) where one;
  elsif act = 'bk' then k0 := encode(gen_random_bytes(24),'hex'); update ein_set set bk = encode(digest(k0,'sha256'),'hex'), bkat = null where one;
  elsif act = 'bkoff' then update ein_set set bk = '', bkat = null where one;
  elsif act = 'wipe' then perform pg_advisory_xact_lock(7702); delete from ein_tx where id > 0; delete from ein_img where id <> ''; delete from ein_cell where k not like 'mem/%' and k not like 'lk/%' and k <> 'ph/0'; delete from ein_here where uid <> ''; update ein_user set me = '{}' where id <> ''; update ein_set set epoch = epoch + 1, nxt = null where one;
  elsif act <> 'list' then raise exception 'no'; end if;
  return (select jsonb_build_object('open',open,'code',code,'bk',bk<>'','bkat',bkat,'key',k0,'users',(select jsonb_agg(jsonb_build_object('id',id,'name',name,'acct',acct,'role',role,'house',house,'blocked',blocked,'made',made,'seen',seen) order by case role when 'admin' then 0 when 'master' then 1 else 2 end, made) from ein_user)) from ein_set); end $$;

revoke all on function ein_x_who(text), ein_x_cell(text,jsonb,text,text[]), ein_x_mem(text), ein_x_token(text), ein_x_nxt(), ein_x_due(), ein_x_acct(text,text) from public, anon, authenticated;
grant execute on function ein_info(), ein_join(text,text,text,text,text), ein_acct(text,text), ein_img_put(text,text), ein_img(text,text), ein_login(text,text), ein_logout(text), ein_pull(text,bigint,boolean), ein_save(text,jsonb), ein_put(text,jsonb), ein_roll(text,text,text,int,boolean), ein_dorm(text,text,jsonb), ein_admin(text,text,text,text), ein_tx(text,jsonb), ein_backup(text,bigint,bigint) to anon;
notify pgrst, 'reload schema';
