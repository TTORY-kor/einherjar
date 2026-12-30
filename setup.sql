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
-- 총관리자가 우편을 확인할 수 있게 된 때. 그 전에 쓴 우편은 보여 주지 않습니다
alter table ein_set add column if not exists mailat timestamptz not null default now();
-- 6판. 내 몫의 셈을 서버가 맡습니다. 처음 올릴 때 한 번, 열려 있는 화면을 새로 고치게 합니다
do $$ begin if not exists(select 1 from information_schema.columns where table_schema = 'public' and table_name = 'ein_set' and column_name = 'v6') then
  alter table ein_set add column v6 timestamptz not null default now(); update ein_set set epoch = epoch + 1 where one; end if; end $$;
alter table ein_user add column if not exists mv bigint not null default 0;
-- 한 번만 받을 수 있는 몫. 같은 근거로는 두 번 받지 못합니다
create table if not exists ein_claim(uid text not null references ein_user(id) on delete cascade, c text not null, n int not null default 0, iid text not null default '', at timestamptz not null default now(), primary key(uid,c));
-- 기숙사와 주점에서 나눈 말. 하루가 지나면 지웁니다
create table if not exists ein_say(id bigserial primary key, room text not null, uid text not null references ein_user(id) on delete cascade, x text not null, at timestamptz not null default now());
create index if not exists ein_say_room on ein_say(room,id);
create table if not exists ein_tx(id bigserial primary key, uid text not null references ein_user(id) on delete cascade, cid text not null, at timestamptz not null, kind text not null, txt text not null, n int not null, bal int not null, item text not null default '', q int not null default 0, oth text not null default '', unique(uid,cid));
insert into ein_set default values on conflict do nothing;
create sequence if not exists ein_seq;
-- 그림. 글과 따로 두고, 보는 사람이 필요할 때만 가져갑니다. 한 장 280,000자(약 200KB), 한 사람 100장, 모두 합쳐 300MB까지입니다
create table if not exists ein_img(id text primary key, uid text not null references ein_user(id) on delete cascade, at timestamptz not null default now(), d text not null);
create index if not exists ein_img_uid on ein_img(uid);

-- 표는 아무도 직접 읽거나 쓸 수 없습니다. 아래 함수로만 드나듭니다.
alter table ein_user enable row level security; alter table ein_token enable row level security;
alter table ein_cell enable row level security; alter table ein_here enable row level security; alter table ein_set enable row level security; alter table ein_tx enable row level security; alter table ein_img enable row level security; alter table ein_claim enable row level security;
revoke all on ein_say, ein_claim, ein_img, ein_tx, ein_user, ein_token, ein_cell, ein_here, ein_set from public, anon, authenticated;
revoke all on sequence ein_say_id_seq, ein_seq, ein_tx_id_seq from public, anon, authenticated;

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

-- 룬 조각을 얼마나 줄지. 숫자만 바꿔 다시 실행하면 됩니다. 확정된 값이 아니라 시험용입니다
--   att 출석, att5 닷새째 출석, toot 글 하나, cap 하루에 글로 받는 한도(0이면 한도 없음), qna 오늘의 질문, rune 오늘의 룬, wish 소원,
--   find 일상에서 한 번에 줍는 한도, turns 하루에 둘러보는 횟수, test 시험용 버튼(0이면 막음), goods 상품마다 [값, 파는 개수(0이면 끝없음)],
--   gacha 뽑기의 처음 값(p 값, lim 하루 한도, R 등급마다 나올 확률, L [물건, 등급]). 운영진이 화면에서 저장하면 그 값을 씁니다
create or replace function ein_x_rule() returns jsonb language sql immutable as $$ select '{"att": 10, "att5": 50, "toot": 1, "cap": 30, "qna": 10, "rune": 10, "wish": 10, "find": 30, "turns": 5, "wk": {"n": 20, "L": [["fish", 3], ["herb", 3], ["mush", 3], ["flour", 3], ["apple", 3], ["berry", 3], ["honey", 3], ["starf", 3]]}, "test": 300, "goods": {"potion": [60, 0], "lamp": [90, 0], "map": [70, 0], "stone": [120, 8], "shield": [200, 4], "cloak": [240, 4], "crown": [120, 0], "bell2": [90, 0], "crow": [200, 6], "quill": [80, 0], "wreath": [150, 0], "bell": [300, 3], "mask": [260, 5], "letter": [180, 0], "wp_star": [180, 0], "wp_vine": [180, 0], "wp_line": [120, 0], "wp_snow": [150, 0], "wp_rune": [260, 0], "tb_birch": [150, 0], "tb_dark": [200, 0], "tb_ice": [260, 0]}, "gacha": {"on": 1, "n": "룬 상자", "d": "열어 보기 전에는 무엇이 들었는지 아무도 모릅니다.", "p": 50, "lim": 0, "R": [75, 21, 4], "L": [["mush",0],["apple",0],["honey",0],["fish",0],["herb",0],["berry",0],["flour",0],["potion",0],["map",0],["lamp",1],["stone",1],["bell2",1],["quill",1],["bun",1],["fly",1],["crow",2],["letter",2],["halo",2]]}}'::jsonb $$;

-- 가입할 수 있는지, 첫 계정인지 알려 줍니다
create or replace function ein_info() returns jsonb language sql security definer set search_path = public, extensions as $$
  select jsonb_build_object('v',18,'r',ein_x_rule(),'now',(extract(epoch from clock_timestamp())*1000)::bigint,'open',open,'code',code<>'','first',not exists(select 1 from ein_user),'phase',(select v from ein_cell where k = 'ph/0')) from ein_set $$;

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
drop function if exists ein_pull(text,bigint,boolean);
create or replace function ein_pull(t text, since bigint, full0 boolean default false, mv0 bigint default -1) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); st boolean := u.role <> 'runner'; c jsonb; m bigint; begin
  if (select nxt from ein_set) <= extract(epoch from now())*1000 then perform ein_x_due(); end if;
  if u.seen < now() - interval '1 minute' then update ein_user set seen = now() where id = u.id; end if;
  select coalesce(jsonb_agg(jsonb_build_array(k,v,seq) order by seq),'[]'), max(seq) into c, m from ein_cell
    where seq > since and (since > 0 or v is not null) and (aud is null or 'u:'||u.id = any(aud) or (st and 'ein' = any(aud)));
  return jsonb_build_object('now',(extract(epoch from clock_timestamp())*1000)::bigint,'c',c,'s',greatest(coalesce(m,0),since),'e',(select epoch from ein_set),'id',u.id,'name',u.name,'role',u.role,'house',u.house) || case when full0 or (mv0 <> -1 and mv0 <> u.mv) then jsonb_build_object('me',u.me,'mv',u.mv) else '{}' end; end $$;

create or replace function ein_save(t text, b jsonb) returns void language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); begin
  if length(b::text) > 200000 then raise exception 'big'; end if; -- 예전 화면이 통째로 보내는 것은 룬 조각과 물건을 빼고 받습니다
  update ein_user set me = me || (b - 'coin' - 'bag'), mv = mv + 1 where id = u.id; end $$;

-- 내 몫. p는 바뀐 칸, rows는 룬 조각과 물건의 드나듦입니다. 얼마를 받을 수 있는지는 근거를 보고 서버가 정합니다
-- 이번 주 부탁. 월요일마다 바뀌고, 기숙사 러너 수에 한 사람 몫을 곱한 만큼 모이면 끝납니다
create or replace function ein_x_wk(w int, h text) returns boolean language sql stable security definer set search_path = public, extensions as $$
  select coalesce((select sum(c.v::text::int) from ein_cell c join ein_user x on c.k = 'wk/'||w||'/'||x.id where c.v is not null and x.house = h),0)
    >= (ein_x_rule()->'wk'->'L'->(w % jsonb_array_length(ein_x_rule()->'wk'->'L'))->>1)::int * greatest(1,(select count(*) from ein_user where house = h and role = 'runner' and not blocked)) $$;

create or replace function ein_me(t text, p jsonb default '[]', rows jsonb default '[]') returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); ru jsonb := ein_x_rule(); m jsonb; bg jsonb; coin int; r jsonb; bad jsonb := '[]'; cc text; q text[]; n0 int; q0 int; it text; why text; cl ein_claim; ce ein_cell; price int; stock int; sd int; today date := (now() at time zone 'Asia/Seoul')::date; kn text; ky text; dy date; dok boolean; a jsonb; wk int := ((((now() at time zone 'Asia/Seoul')::date - date '1970-01-01') + 3) / 7)::int; begin
  if jsonb_typeof(p) <> 'array' or jsonb_typeof(rows) <> 'array' or jsonb_array_length(p) > 250 or jsonb_array_length(rows) > 100 or length(p::text) > 200000 or length(rows::text) > 40000 then raise exception 'big'; end if;
  perform pg_advisory_xact_lock(7702);
  select * into u from ein_user where id = u.id for update;
  m := u.me; bg := coalesce(m->'bag','{}'); coin := coalesce((m->>'coin')::int,0);
  if jsonb_array_length(rows) > 0 and (select count(*) from ein_tx where uid = u.id and at > now() - interval '1 hour') > 3000 then raise exception 'big'; end if;
  for r in select * from jsonb_array_elements(rows) loop
    if exists(select 1 from ein_tx where uid = u.id and cid = left(r->>0,40)) then continue; end if;
    n0 := coalesce((r->>4)::int,0); q0 := coalesce((r->>7)::int,0); cc := left(coalesce(r->>9,''),160); it := left(coalesce(r->>10,''),40);
    q := string_to_array(cc,':'); kn := coalesce(q[1],''); ky := substr(cc,length(kn)+2); why := null; dok := false;
    if q[2] ~ '^\d{4}-\d{1,2}-\d{1,2}$' then begin dy := q[2]::date; dok := abs(dy - today) <= 1; exception when others then dok := false; end; end if;
    if cc <> '' and kn not like '-%' and kn <> 'test' and exists(select 1 from ein_claim where uid = u.id and c = cc) then why := 'dup';
    elsif kn like '-%' then
      -- 되돌리기. 받은 적이 있을 때만 받은 만큼 돌려받습니다
      cl := null; delete from ein_claim where uid = u.id and c = substr(cc,2) returning * into cl;
      if cl.c is null then continue; end if; n0 := -cl.n; q0 := 0; cc := '';
    elsif q0 = 0 then
      if kn = 'buy' then
        it := coalesce(q[3],''); price := null; stock := 0; select * into ce from ein_cell where k = 'goods/'||it and v is not null;
        if ce.k is not null then price := (ce.v->>'p')::int; stock := coalesce((ce.v->>'q')::int,0); else price := (ru->'goods'->it->>0)::int; stock := coalesce((ru->'goods'->it->>1)::int,0); end if;
        select coalesce(v::text::int,0) into sd from ein_cell where k = 'sold/'||it; sd := coalesce(sd,0);
        if price is null or price < 0 then why := 'no'; elsif stock > 0 and sd >= stock then why := 'sold'; elsif coin < price then why := 'short';
        else n0 := -price; perform ein_x_cell('sold/'||it, to_jsonb(sd+1), u.id, null); end if;
      elsif kn = 'att' then if dok and n0 in ((ru->>'att')::int,(ru->>'att5')::int) then null; else why := 'no'; end if;
      elsif kn in ('rune','qna') then if dok then n0 := (ru->>kn)::int; else why := 'no'; end if;
      elsif kn = 'wk' then
        if ky !~ '^\d{1,6}$' or ky::int not in (wk, wk-1) or not exists(select 1 from ein_cell where k = 'wk/'||ky||'/'||u.id and v is not null) or not ein_x_wk(ky::int, u.house) then why := 'no'; else n0 := (ru->'wk'->>'n')::int; end if;
      elsif cc = 'wish' then n0 := (ru->>'wish')::int;
      elsif kn = 'day' then if not dok or q[3] !~ '^\d{1,2}$' or q[3]::int not between 1 and (ru->>'turns')::int or n0 not between 1 and (ru->>'find')::int then why := 'no'; end if;
      elsif kn = 'toot' then
        n0 := (ru->>'toot')::int;
        if ky !~ '^(toot|re)/' or not exists(select 1 from ein_cell where k = ky and own = u.id and v is not null) then continue; end if;
        if (ru->>'cap')::int > 0 and (select coalesce(sum(n),0) from ein_claim where uid = u.id and c like 'toot:%' and (at at time zone 'Asia/Seoul')::date = today) + n0 > (ru->>'cap')::int then continue; end if;
      elsif kn = 'pay' then
        select * into ce from ein_cell where k = 'pay/'||u.id||'/'||ky and v is not null; if ce.k is null then why := 'no'; else n0 := (ce.v->>'n')::int; end if;
      elsif kn = 'test' then if (ru->>'test')::int > 0 then n0 := (ru->>'test')::int; cc := ''; else why := 'no'; end if;
      else why := 'no'; end if;
    else
      n0 := 0;
      if it !~ '^\w{1,40}$' then why := 'no';
      elsif q0 < 0 then if coalesce((bg->>it)::int,0) < -q0 then why := 'short';
        elsif kn = 'wkg' then
          if q0 <> -1 or q[2] <> wk::text or it <> ru->'wk'->'L'->(wk % jsonb_array_length(ru->'wk'->'L'))->>0 then why := 'no';
          else select coalesce(v::text::int,0) into sd from ein_cell where k = 'wk/'||wk||'/'||u.id; perform ein_x_cell('wk/'||wk||'/'||u.id, to_jsonb(coalesce(sd,0)+1), u.id, null); end if;
        end if;
      elsif q0 <> 1 then why := 'no';
      elsif kn = 'got' then if not exists(select 1 from ein_claim where uid = u.id and c = 'buy:'||ky||':'||it) then why := 'no'; end if;
      elsif kn = 'day' then if not dok or q[3] !~ '^\d{1,2}$' or q[3]::int not between 1 and (ru->>'turns')::int then why := 'no'; end if;
      elsif kn = 'fish' then if it <> 'fish' or not dok or q[3] !~ '^\d{1,2}$' or q[3]::int not between 1 and (ru->>'turns')::int then why := 'no'; end if;
      elsif kn = 'cook' then if (select count(*) from ein_claim where uid = u.id and c like 'mix:'||ky||':%') < 2 then why := 'no'; end if;
      -- 화분에서 거둔 꽃. 다 자라려면 며칠이 걸리므로 이틀에 한 번만 받습니다
      elsif kn = 'pot' then if it !~ '^fl_[a-z]{2,12}$' or exists(select 1 from ein_claim where uid = u.id and c like 'pot:%' and at > now() - interval '46 hours') then why := 'no'; end if;
      elsif kn = 'gift' then if ky !~ '^dm/' or not exists(select 1 from ein_cell where k = ky and v->>4 = it and v->>0 <> 'u:'||u.id and 'u:'||u.id = any(aud)) then why := 'no'; end if;
      else why := 'no'; end if;
    end if;
    if why is not null then bad := bad || to_jsonb(why); continue; end if;
    coin := coin + n0;
    if q0 <> 0 then if coalesce((bg->>it)::int,0) + q0 <= 0 then bg := bg - it; else bg := jsonb_set(bg,array[it],to_jsonb(coalesce((bg->>it)::int,0) + q0),true); end if; end if;
    if cc <> '' then insert into ein_claim(uid,c,n,iid) values (u.id,cc,n0,it); end if;
    insert into ein_tx(uid,cid,at,kind,txt,n,bal,item,q,oth) values (u.id, left(r->>0,40), least(now(), greatest(now() - interval '7 days', to_timestamp((r->>1)::bigint/1000.0))), left(r->>2,10), left(coalesce(r->>3,''),120), n0, coin, left(coalesce(r->>6,''),40), q0, left(coalesce(r->>8,''),20));
  end loop;
  -- 바뀐 칸만 고칩니다. 룬 조각과 물건은 이 길로 바꿀 수 없습니다
  for r in select * from jsonb_array_elements(p) loop
    kn := r->>0;
    if kn not in ('att','last','rune','wish','read','log','mark','led','ex','xl','rc','rd','dot','worn','rel','got','paid','set','light','vol','rm','aw','fav','qp','nr','dk','bagt','dm') then continue; end if;
    if jsonb_array_length(r) = 2 then m := case when r->1 = 'null' then m - kn else jsonb_set(m,array[kn],r->1,true) end; continue; end if;
    if jsonb_typeof(m->kn) is distinct from 'object' and jsonb_typeof(m->kn) is distinct from 'array' then m := jsonb_set(m,array[kn],case kn when 'att' then '[0,0,0,0]' when 'last' then '["","","",""]' else '{}' end::jsonb,true); end if;
    ky := left(r->>1,200); a := r->2;
    if a = 'null' then m := m #- array[kn,ky]; continue; end if;
    if kn = 'dm' and jsonb_typeof(a) = 'array' and jsonb_typeof(m->'dm'->ky) = 'array' then
      select coalesce(jsonb_agg(z order by (z->>3)::numeric),'[]') into a from (select z from (select distinct on (z->>3) z from jsonb_array_elements((m->'dm'->ky)||a) z) y order by (z->>3)::numeric desc limit 100) x; end if;
    m := jsonb_set(m,array[kn,ky],a,true);
  end loop;
  m := m || jsonb_build_object('coin',coin,'bag',bg);
  if length(m::text) > 300000 then raise exception 'big'; end if;
  update ein_user set me = m, mv = mv + 1 where id = u.id returning mv into u.mv;
  return jsonb_build_object('mv',u.mv,'me',m,'no',bad); end $$;


-- 뽑기. 무엇이 나올지는 서버가 고르고, 값을 빼고 물건을 넣는 일까지 한 번에 합니다. cid가 같으면 다시 뽑지 않고 지난 결과를 돌려줍니다
create or replace function ein_gacha(t text, cid text, n int) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); g jsonb; m jsonb; bg jsonb; coin int; cost int; had text; cnt int; res text[] := '{}'; w int[]; tot int; x int; gr int; it text; L jsonb; i int; today date := (now() at time zone 'Asia/Seoul')::date; begin
  if cid !~ '^[a-z0-9]{6,30}$' or n not in (1,10) then raise exception 'no'; end if;
  perform pg_advisory_xact_lock(7702);
  select * into u from ein_user where id = u.id for update; m := u.me;
  select c.iid into had from ein_claim c where c.uid = u.id and c.c = 'gc:'||cid;
  if had is not null then return jsonb_build_object('r',to_jsonb(string_to_array(had,',')),'mv',u.mv,'me',m); end if;
  g := coalesce((select v from ein_cell where k = 'gc/0' and v is not null), ein_x_rule()->'gacha');
  if coalesce(g->>'on','0') <> '1' then raise exception 'gshut'; end if;
  coin := coalesce((m->>'coin')::int,0); bg := coalesce(m->'bag','{}'); cost := (g->>'p')::int * n;
  if coin < cost then raise exception 'short'; end if;
  if (g->>'lim')::int > 0 then
    select coalesce(sum(array_length(string_to_array(c.iid,','),1)),0) into cnt from ein_claim c where c.uid = u.id and c.c like 'gc:%' and (c.at at time zone 'Asia/Seoul')::date = today;
    if cnt + n > (g->>'lim')::int then raise exception 'glim'; end if; end if;
  -- 물건이 하나도 없는 등급은 확률에서 뺍니다
  select array_agg(case when exists(select 1 from jsonb_array_elements(g->'L') e where (e->>1)::int = q.o-1) then q.y::int else 0 end order by q.o) into w from jsonb_array_elements_text(g->'R') with ordinality q(y,o);
  tot := w[1]+w[2]+w[3]; if tot < 1 then raise exception 'gshut'; end if;
  for i in 1..n loop
    x := (('x'||encode(gen_random_bytes(4),'hex'))::bit(32)::bigint % tot)::int;
    gr := case when x < w[1] then 0 when x < w[1]+w[2] then 1 else 2 end;
    select jsonb_agg(e->>0) into L from jsonb_array_elements(g->'L') e where (e->>1)::int = gr;
    it := L->>((('x'||encode(gen_random_bytes(4),'hex'))::bit(32)::bigint % jsonb_array_length(L))::int);
    res := res || (it||':'||gr); bg := jsonb_set(bg,array[it],to_jsonb(coalesce((bg->>it)::int,0)+1),true);
    insert into ein_tx(uid,cid,at,kind,txt,n,bal,item,q,oth) values (u.id,'g'||cid||'x'||i,now(),'물건','뽑기에서 나왔습니다',0,coin-cost,it,1,'');
    if gr = 2 then perform ein_x_cell('gl/'||to_char(clock_timestamp(),'YYYYMMDDHH24MISSUS')||u.id, jsonb_build_array(u.id,it,(extract(epoch from clock_timestamp())*1000)::bigint), u.id, null); end if;
  end loop;
  coin := coin - cost;
  insert into ein_tx(uid,cid,at,kind,txt,n,bal) values (u.id,'g'||cid,now(),'구매','뽑기 '||n||'번',-cost,coin);
  insert into ein_claim(uid,c,n,iid) values (u.id,'gc:'||cid,-cost,array_to_string(res,','));
  m := m || jsonb_build_object('coin',coin,'bag',bg);
  update ein_user set me = m, mv = mv + 1 where id = u.id returning mv into u.mv;
  return jsonb_build_object('r',to_jsonb(res),'mv',u.mv,'me',m); end $$;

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
    -- 우편은 내용 없이 날마다 누가 누구와 몇 통 주고받았는지만 내보냅니다
    'ml',(select coalesce(jsonb_agg(jsonb_build_array(d,coalesce(a.name,'떠난 러너'),coalesce(b.name,'떠난 러너'),w,c1,c2) order by d desc, c1+c2 desc),'[]') from (
      select to_char(to_timestamp((v->>3)::numeric/1000) at time zone 'Asia/Seoul','YYYY-MM-DD') d, split_part(regexp_replace(split_part(k,'/',2),'^o:',''),'|',1) h1, split_part(regexp_replace(split_part(k,'/',2),'^o:',''),'|',2) h2, case when k like 'dm/o:%' then '오너' else '캐릭터' end w,
        count(*) filter (where v->>0 = split_part(regexp_replace(split_part(k,'/',2),'^o:',''),'|',1)) c1, count(*) filter (where v->>0 = split_part(regexp_replace(split_part(k,'/',2),'^o:',''),'|',2)) c2
      from ein_cell where k like 'dm/%' and v is not null and (v->>3)::numeric >= (select extract(epoch from mailat)*1000 from ein_set) and split_part(k,'/',2) !~ '(^|:|\|)(ein|sys|sto)(\||$)' group by 1,2,3,4) z
      left join ein_user a on 'u:'||a.id = h1 left join ein_user b on 'u:'||b.id = h2),
    'users',(select coalesce(jsonb_agg(jsonb_build_array(u.name,u.role,u.house,coalesce(u.me->>'coin','0'),coalesce(u.me->>'bagt',''),coalesce(p.c,0),coalesce(p.d,0),p.l,round(extract(epoch from u.seen)*1000),u.blocked) order by u.name),'[]') from ein_user u left join (
      select h, count(*) c, count(*) filter (where w > extract(epoch from now())*1000 - 172800000) d, max(w) l from (
        select v->>'h' h, (v->>'at')::numeric w from ein_cell where k like 'toot/%' and v is not null union all select v->>0, (v->>3)::numeric from ein_cell where k like 're/%' and v is not null) z group by h) p on p.h = 'u:'||u.id),
    'sc',(select coalesce(jsonb_agg(jsonb_build_array(v->'nx',v->>'h',v->'n',jsonb_array_length(v->'L'),v->>'rp',coalesce(v->>'off','0'),(select string_agg(e,E'\n\n') from jsonb_array_elements_text(v->'L') e)) order by v->'nx'),'[]') from ein_cell where k like 'sc/%' and v is not null)); end $$;

-- 지금 접속한 사람. 운영진만 봅니다. 창을 열어 두면 1분에 한 번 적히므로 두세 분 안쪽이 지금 들어와 있는 사람입니다
create or replace function ein_on(t text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); begin
  if u.role = 'runner' then raise exception 'no'; end if;
  return (select coalesce(jsonb_agg(jsonb_build_array(id,floor(extract(epoch from now()-seen))) order by seen desc),'[]') from ein_user where not blocked and seen > now() - interval '1 day'); end $$;

-- 우편 확인. 총관리자만 부를 수 있고, 대화를 열 때마다 운영 기록에 남습니다. 총괄과 주고받은 우편은 원래 우편함에 있으므로 뺍니다
create or replace function ein_mail(t text, k0 text default '') returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); m0 numeric := (select extract(epoch from mailat)*1000 from ein_set); now0 bigint := (extract(epoch from clock_timestamp())*1000)::bigint; r jsonb; nm text; tx text; begin
  if u.role <> 'admin' then raise exception 'no'; end if;
  if coalesce(k0,'') = '' then
    select coalesce(jsonb_agg(jsonb_build_array(p,c,l) order by l desc),'[]') into r from (
      select split_part(k,'/',2) p, count(*) c, max((v->>3)::numeric) l from ein_cell where k like 'dm/%' and v is not null and (v->>3)::numeric >= m0 and split_part(k,'/',2) !~ '(^|:|\|)(ein|sys|sto)(\||$)' group by 1) x;
    return jsonb_build_object('at',round(m0),'L',r); end if;
  if k0 !~ '^(o:)?u:[0-9a-f]+\|u:[0-9a-f]+$' then raise exception 'no'; end if;
  select coalesce(jsonb_agg(v order by (v->>3)::numeric),'[]') into r from (select v from ein_cell where k like 'dm/'||k0||'/%' and v is not null and (v->>3)::numeric >= m0 order by (v->>3)::numeric desc limit 500) x;
  select string_agg(coalesce(x.name,'떠난 러너'),', ' order by q.o) into nm from regexp_split_to_table(regexp_replace(k0,'^o:',''),'\|') with ordinality q(h,o) left join ein_user x on 'u:'||x.id = q.h;
  tx := nm||'의 '||case when k0 like 'o:%' then '오너' else '캐릭터' end||' 우편을 열어 보았습니다';
  if not exists(select 1 from ein_cell where k like 'ol/%' and own = u.id and v->>1 = tx and (v->>3)::numeric > now0 - 600000) then
    perform ein_x_cell('ol/'||to_char(clock_timestamp(),'YYYYMMDDHH24MISSUS')||u.id, jsonb_build_array('u:'||u.id,tx,3,now0), u.id, array['ein']); end if;
  return jsonb_build_object('at',round(m0),'M',r); end $$;

-- 신청 안내 페이지. 로그인하지 않은 사람도 읽습니다. 숨긴 글은 운영진에게만 내려갑니다
create or replace function ein_guide(t text default '') returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user; st boolean := false; r jsonb; begin
  if coalesce(t,'') <> '' then u := ein_x_who(t); st := u.role <> 'runner'; end if;
  select coalesce(jsonb_object_agg(substr(k,4), case when st then v when v->>'off' = '1' then '{"off":1}'::jsonb
    when jsonb_typeof(v->'S') = 'array' then jsonb_set(v,'{S}',coalesce((select jsonb_agg(e order by i) from jsonb_array_elements(v->'S') with ordinality x(e,i) where coalesce(e->>'off','0') <> '1'),'[]'))
    else v end),'{}') into r from ein_cell where k like 'gd/%' and v is not null;
  return jsonb_build_object('st',st,'n',u.name,'c',r); end $$;

-- 쓰기. ops = [{k:열쇠, v:값(없으면 지움), d:더할 수}]
create or replace function ein_put(t text, ops jsonb) returns void language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); st boolean := u.role <> 'runner'; me text := 'u:'||u.id; o jsonb; k0 text; v0 jsonb; q text[]; kd text; c ein_cell; ok boolean; a text[]; h0 text; begin
  if jsonb_typeof(ops) <> 'array' or jsonb_array_length(ops) > 60 or length(ops::text) > 260000 then raise exception 'big'; end if;
  perform pg_advisory_xact_lock(7702);
  for o in select * from jsonb_array_elements(ops) loop
    k0 := o->>'k'; v0 := nullif(o->'v','null'::jsonb); q := string_to_array(k0,'/'); kd := q[1]; a := null; ok := false; c := null;
    if k0 is null or length(k0) > 120 or k0 !~ '^[0-9A-Za-z가-힣_|:./ -]+$' then raise exception 'no'; end if;
    select * into c from ein_cell where k = k0;
    if kd in ('toot','re') then
      h0 := case when kd = 'toot' then v0->>'h' else v0->>0 end;
      ok := case when c.k is null then v0 is not null and (h0 = me or (st and h0 = 'ein')) else (c.own = u.id or st) and (v0 is null or h0 = case when kd='toot' then c.v->>'h' else c.v->>0 end) end;
    elsif kd = 'say' then
      -- 두 화면이 같은 차례를 처리해도 기록은 한 번만 남깁니다
      if c.k is not null and st and q[3] like 'ms%' then continue; end if;
      ok := c.k is null and (st or (v0->>0 = 'a' and v0->>1 = u.name));
    elsif kd = 'dm' then
      a := string_to_array(regexp_replace(q[2],'^o:',''),'|');
      ok := c.k is null and array_length(a,1) = 2 and ((v0->>0 = me and me = any(a)) or (st and v0->>0 = 'ein' and 'ein' = any(a)));
    elsif kd = 'ask' then a := array[me,'ein']; ok := c.k is null and v0->>'who' = me;
    elsif kd = 'fv' then ok := q[3] = u.id;
    elsif kd = 'lk' then ok := q[2] = u.id;
    elsif kd = 'qa' then ok := q[2] = u.id and (v0 is null or length(coalesce(v0->>'x','')) <= 400);
    elsif kd = 'pf' then ok := q[2] = u.id and array_length(q,1) = 2 and (v0 is null or length(v0::text) < 180000);
    elsif kd = 'rl' then ok := q[2] = u.id and (v0 is null or length(v0::text) < 600);
    -- 내 책상. dn은 남이 두고 간 쪽지, dw는 남이 준 물
    elsif kd = 'dn' then ok := array_length(q,1) = 3 and q[3] ~ '^[a-z0-9]{6,30}$' and case when c.k is null then v0 is not null and v0->>'h' = me and q[2] <> u.id and char_length(coalesce(v0->>'x','')) between 1 and 80 and length(v0::text) < 700
        and exists(select 1 from ein_user where id = q[2]) and (select count(*) from ein_cell where k like 'dn/'||q[2]||'/%' and own = u.id and v is not null) < 10
        else v0 is null and (c.v is null or c.v->>'h' = me or q[2] = u.id or st) end;
    elsif kd = 'dw' then ok := array_length(q,1) = 4 and q[4] = u.id and q[2] <> u.id and q[3] ~ '^\d{4}-\d{1,2}-\d{1,2}$' and v0::text = '1' and exists(select 1 from ein_user where id = q[2])
        and not exists(select 1 from ein_cell where k like 'dw/%/'||q[3]||'/'||u.id and k <> k0 and v is not null); -- 남의 화분에는 하루에 한 번만
      if ok then ok := abs(q[3]::date - (now() at time zone 'Asia/Seoul')::date) <= 1; end if;
    elsif kd = 'dc' then ok := st and q[2] in ('n','r','w','s') and array_length(q,1) = 2;
    elsif kd = 'jn' then ok := q[3] = u.name;
    elsif kd = 'sold' then ok := o ? 'd' and (o->>'d')::int = 1;
    elsif kd in ('hp','bs','st','room','gone','pd','fq','sp','goods','wx','qo','qt') then ok := st;
    elsif kd = 'gc' then ok := st and k0 = 'gc/0' and jsonb_typeof(v0) = 'object' and length(v0::text) < 6000 and v0->>'on' in ('0','1') and v0->>'p' ~ '^[1-9][0-9]{0,4}$' and v0->>'lim' ~ '^[0-9]{1,3}$'
        and jsonb_typeof(v0->'R') = 'array' and jsonb_array_length(v0->'R') = 3 and not exists(select 1 from jsonb_array_elements_text(v0->'R') e where e !~ '^[0-9]{1,3}$') and (select sum(e::int) from jsonb_array_elements_text(v0->'R') e) = 100
        and jsonb_typeof(v0->'L') = 'array' and jsonb_array_length(v0->'L') between 1 and 80 and not exists(select 1 from jsonb_array_elements(v0->'L') e where coalesce(e->>0,'') !~ '^\w{1,40}$' or coalesce(e->>1,'') !~ '^[012]$');
    elsif kd = 'bg' then ok := u.role = 'admin' and k0 = 'bg/0' and (v0 is null or jsonb_typeof(v0) = 'object' and length(v0::text) < 3000);
    elsif kd = 'ph' then ok := u.role = 'admin' and k0 = 'ph/0' and v0::text in ('0','1','2','3');
    elsif kd = 'ol' then a := array['ein']; ok := st and c.k is null and v0->>0 = me;
    elsif kd = 'sc' then a := array['ein'];
      ok := st and (v0 is null or (q[2] ~ '^[a-z0-9]{1,24}$' and v0->>'h' in ('ein','sys','sto') and jsonb_typeof(v0->'L') = 'array' and jsonb_array_length(v0->'L') between 1 and 60 and v0->>'nx' ~ '^[0-9]{13}$' and v0->>'s' ~ '^[0-9]{13}$' and v0->>'p' ~ '^[0-3]$' and (v0->>'g')::int between 5 and 86400 and v0->>'rp' in ('','day','week')
        and not exists(select 1 from jsonb_array_elements(v0->'L') e where jsonb_typeof(e) <> 'string' or char_length(e#>>'{}') not between 1 and 2000)
        and (c.v is not null or (select count(*) from ein_cell where k like 'sc/%' and v is not null) < 100)));
      -- 몇 번째까지 올렸는지는 서버가 적은 값만 믿습니다
      if v0 is not null then v0 := v0 - 'n' - 'la' - 'tid' || jsonb_build_object('n',coalesce((c.v->>'n')::int,0)) || case when c.v ? 'la' then jsonb_build_object('la',c.v->'la','tid',c.v->'tid') else '{}' end; end if;
    -- 마스레이드. mr은 전장, mq는 다음 공격 목록(운영진만 봄), mc는 러너의 계획(본인과 운영진만 봄), mj는 고른 역할
    elsif kd = 'mq' then ok := st; a := array['ein'];
    elsif kd = 'mj' then ok := q[3] = u.id and v0::text ~ '^[0-9]$';
    elsif kd = 'mr' then ok := st and (v0 is null or jsonb_typeof(v0->'P') = 'object');
      -- 두 화면이 같은 차례를 동시에 처리하면 먼저 온 것만 받고, 늦은 쪽은 지금 전장을 다시 받아 갑니다
      if ok and v0 is not null and c.v is not null and (v0->>'sq')::bigint <> (c.v->>'sq')::bigint + 1 then perform ein_x_cell(k0, c.v, u.id, null); continue; end if;
    elsif kd = 'mc' then a := array[me,'ein']; ok := q[3] = u.id and array_length(q,1) = 3 and v0 is not null and length(v0::text) < 300;
      if ok then
        if not exists(select 1 from ein_cell where k = 'mr/'||q[2] and v->>'st' = 'plan' and v->>'t' = v0->>'t' and v->'P' ? u.id) then continue; end if;
        perform ein_x_cell('mz/'||q[2]||'/'||u.id, v0->'t', u.id, null);
      end if;
    -- 신청 안내 페이지의 글. 운영진만 고칩니다. 게임 사이트의 화면으로는 내려가지 않습니다
    elsif kd = 'gd' then ok := st and array_length(q,1) = 2 and q[2] ~ '^[a-z0-9]{1,24}$' and (v0 is null or jsonb_typeof(v0) = 'object' and length(v0::text) < 150000)
      and (c.k is not null or v0 is null or (select count(*) from ein_cell where k like 'gd/%' and v is not null) < 60); a := array['guide'];
    elsif kd = 'memo' then ok := st; a := array['ein'];
    elsif kd = 'an' then ok := st; select aud into a from ein_cell where k = 'ask/'||q[2]; a := coalesce(a,array['ein']);
    elsif kd = 'pay' then ok := st and c.k is null; a := array['u:'||q[2],'ein'];
    end if;
    if ok is not true then raise exception 'no'; end if;
    if o ? 'd' then
      if kd <> 'sold' and k0 !~ '^bs/[a-z0-9]+/dg$' then raise exception 'no'; end if;
      v0 := to_jsonb(coalesce((c.v)::text::int,0) + (o->>'d')::int);
    end if;
    if c.k is null and v0 is null then continue; end if;
    -- 글을 지우면 그 글에 붙은 그림도 지웁니다
    if v0 is null and kd in ('toot','re') and c.v is not null and c.own is not null then
      declare g int; begin
        delete from ein_claim where uid = c.own and ein_claim.c = 'toot:'||k0 returning n into g;
        if g is null and coalesce(case when kd='toot' then c.v->>'at' else c.v->>3 end,'') ~ '^\d{13}$' and (case when kd='toot' then c.v->>'at' else c.v->>3 end)::bigint < (select extract(epoch from v6)*1000 from ein_set) then
          g := least((ein_x_rule()->>'toot')::int, coalesce(case when kd='toot' then c.v->>'pay' else c.v->>4 end,'0')::int); end if;
        if g > 0 then
          update ein_user x set me = x.me || jsonb_build_object('coin',coalesce((x.me->>'coin')::int,0) - g), mv = x.mv + 1 where x.id = c.own;
          insert into ein_tx(uid,cid,at,kind,txt,n,bal) select x.id, 'del'||left(encode(digest(k0,'sha256'),'hex'),30), now(), '회수', '글을 지워 회수되었습니다', -g, (x.me->>'coin')::int from ein_user x where x.id = c.own on conflict do nothing;
        end if; end;
    end if;
    if v0 is null and kd in ('toot','re') then
      delete from ein_img where uid = c.own and id in (select jsonb_array_elements_text(z) from (select case when kd = 'toot' then c.v->'im' else c.v->9 end z) y where jsonb_typeof(z) = 'array');
    end if;
    -- 두상이나 전신 이미지를 바꾸거나 빼면 쓰지 않게 된 옛 이미지도 지웁니다
    if kd = 'pf' and c.v is not null then
      delete from ein_img where uid = u.id and id in (select x from jsonb_path_query(c.v,'$.**.pic') p, lateral (select p#>>'{}' x) q union select c.v->>'av')
        and coalesce(v0::text,'') not like '%"'||id||'"%';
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
  if raid then
    -- 끝난 원정이거나 초대받지 않은 원정이면 막고, 한 차례에 한 번만 받습니다
    if coalesce((select v#>>'{}' from ein_cell where k = 'st/'||rm),(select v->>'s' from ein_cell where k = 'room/'||rm),'진행 중') = '종료' or exists(select 1 from ein_cell where k = 'room/'||rm and jsonb_typeof(v->'who') = 'array' and not v->'who' ? u.name) then raise exception 'shut'; end if;
    tn := coalesce((select v::text::int from ein_cell where k = 'bs/'||rm||'/tn' and v is not null),tn);
    if (select (v->>2)::int from ein_cell where k = 'ac/'||rm||'/'||u.name and v is not null) = tn then raise exception 'turn'; end if;
  end if;
  hit := raid and kind = '공격' and coalesce((select v::text from ein_cell where k = 'bs/'||rm||'/dm'),'0') <> '1';
  perform ein_x_cell('say/'||rm||'/'||to_char(clock_timestamp(),'YYYYMMDDHH24MISSUS')||u.id, jsonb_build_array('d',u.name,kind,n,case when hit then n else 0 end), u.id, null);
  if raid then perform ein_x_cell('ac/'||rm||'/'||u.name, jsonb_build_array(kind,n,tn), u.id, null); end if;
  if hit then select coalesce((select v::text::int from ein_cell where k = 'bs/'||rm||'/dg'),0) into d; perform ein_x_cell('bs/'||rm||'/dg', to_jsonb(d+n), u.id, null); end if;
  return n; end $$;

-- 기숙사. 내 자리를 알리고 같은 방 사람을 받아 옵니다
create or replace function ein_dorm(t text, rm text, b jsonb) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u ein_user := ein_x_who(t); L jsonb; G jsonb := '[]'; w text; begin
  rm := left(rm,20);
  if b ? 'x' then
    insert into ein_here(uid,room,x,y,em,say,sid,at) values (u.id,rm,(b->>'x')::int,(b->>'y')::int,left(coalesce(b->>'em',''),2),left(coalesce(b->>'say',''),200),(b->>'sid')::bigint,now())
    on conflict (uid) do update set room=excluded.room,x=excluded.x,y=excluded.y,em=excluded.em,say=excluded.say,sid=excluded.sid,at=now();
  end if;
  select coalesce(jsonb_agg(jsonb_build_object('id',uid,'x',x,'y',y,'em',em,'say',say,'sid',sid)),'[]') into L from ein_here where room = rm and uid <> u.id and at > now() - interval '12 seconds';
  if b is null or not b ? 'lg' then return L; end if;
  -- 나눈 말은 하루 동안만 남습니다. 학교 기숙사의 말은 같은 기숙사와 운영진만 읽고 씁니다
  if u.role <> 'runner' or rm !~ '^[12]' or substr(rm,2) = u.house then
    if jsonb_typeof(b->'l') = 'array' and b ? 'x' then
      if (select count(*) from ein_say where uid = u.id and at > now() - interval '1 minute') < 60 then
        for w in select left(e,200) from jsonb_array_elements_text(b->'l') e limit 10 loop if btrim(w) <> '' then insert into ein_say(room,uid,x) values (rm,u.id,w); end if; end loop; end if;
    end if;
    if random() < .03 then delete from ein_say where at < now() - interval '24 hours'; end if;
    select coalesce(jsonb_agg(jsonb_build_array(id,uid,x,round(extract(epoch from at)*1000)) order by id),'[]') into G from (select * from ein_say where room = rm and id > coalesce((b->>'lg')::bigint,0) and at > now() - interval '24 hours' order by id desc limit 200) z;
  end if;
  return jsonb_build_object('L',L,'G',G); end $$;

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
  elsif act = 'del' then
    -- 계정 지우기. b가 all이면 쓴 글까지, 아니면 글은 이름과 함께 남깁니다. 관리자는 권한을 먼저 내려야 지울 수 있습니다
    perform pg_advisory_xact_lock(7701); select * into x from ein_user where id = a for update; if x.id is null or x.id = u.id or x.role = 'admin' then raise exception 'no'; end if;
    perform pg_advisory_xact_lock(7702);
    update ein_cell set v = null, seq = nextval('ein_seq') where v is not null and (
      k in ('lk/'||a, 'pf/'||a) or k like 'rl/'||a||'/%' or k like 'dn/'||a||'/%' or k like 'dw/'||a||'/%' or (k like 'dw/%' and split_part(k,'/',4) = a) or k like 'fv/%/'||a or k like 'mc/%/'||a or k like 'mj/%/'||a
      or (b = 'all' and (k like 'qa/'||a||'/%' or (k like 'toot/%' and v->>'h' = 'u:'||a) or (k like 're/%' and v->>0 = 'u:'||a) or (k like 'ask/%' and v->>'who' = 'u:'||a) or (k like 'dn/%' and v->>'h' = 'u:'||a)
        or (k like 'dm/%' and 'u:'||a = any(string_to_array(regexp_replace(split_part(k,'/',2),'^o:',''),'|'))) or (k like 'say/%' and own = a and v->>0 in ('a','d') and v->>1 = x.name)
        or (split_part(k,'/',1) in ('ac','jn') and split_part(k,'/',3) = x.name))));
    if b = 'all' then perform ein_x_cell('mem/'||a, null, a, null);
    else perform ein_x_cell('mem/'||a, jsonb_build_object('name',x.name,'role','runner','house',x.house,'blocked',true,'gone',1), a, null); update ein_cell set v = v - 'im', seq = nextval('ein_seq') where k like 'toot/%' and v->>'h' = 'u:'||a and v ? 'im'; update ein_cell set v = jsonb_set(v,'{9}','[]'), seq = nextval('ein_seq') where k like 're/%' and v->>0 = 'u:'||a and jsonb_typeof(v->9) = 'array' and jsonb_array_length(v->9) > 0; end if;
    delete from ein_user where id = a;
  elsif act = 'open' then update ein_set set open = (b = '1') where one;
  elsif act = 'code' then update ein_set set code = left(trim(b),30) where one;
  elsif act = 'bk' then k0 := encode(gen_random_bytes(24),'hex'); update ein_set set bk = encode(digest(k0,'sha256'),'hex'), bkat = null where one;
  elsif act = 'bkoff' then update ein_set set bk = '', bkat = null where one;
  elsif act = 'wipe' then perform pg_advisory_xact_lock(7702); delete from ein_say where id > 0; delete from ein_tx where id > 0; delete from ein_claim where uid <> ''; delete from ein_img where id <> ''; delete from ein_cell where k not like 'mem/%' and k not like 'lk/%' and k not like 'gd/%' and k not in ('ph/0','qt/ex'); delete from ein_here where uid <> ''; update ein_user set me = '{}', mv = mv + 1 where id <> ''; update ein_set set epoch = epoch + 1, nxt = null where one;
  elsif act <> 'list' then raise exception 'no'; end if;
  return (select jsonb_build_object('open',open,'code',code,'bk',bk<>'','bkat',bkat,'key',k0,'users',(select jsonb_agg(jsonb_build_object('id',id,'name',name,'acct',acct,'role',role,'house',house,'blocked',blocked,'made',made,'seen',seen) order by case role when 'admin' then 0 when 'master' then 1 else 2 end, made) from ein_user)) from ein_set); end $$;

revoke all on function ein_x_who(text), ein_x_cell(text,jsonb,text,text[]), ein_x_mem(text), ein_x_token(text), ein_x_nxt(), ein_x_due(), ein_x_acct(text,text), ein_x_rule(), ein_x_wk(int,text) from public, anon, authenticated;
grant execute on function ein_info(), ein_join(text,text,text,text,text), ein_acct(text,text), ein_img_put(text,text), ein_img(text,text), ein_login(text,text), ein_logout(text), ein_pull(text,bigint,boolean,bigint), ein_me(text,jsonb,jsonb), ein_mail(text,text), ein_on(text), ein_gacha(text,text,int), ein_save(text,jsonb), ein_put(text,jsonb), ein_guide(text), ein_roll(text,text,text,int,boolean), ein_dorm(text,text,jsonb), ein_admin(text,text,text,text), ein_tx(text,jsonb), ein_backup(text,bigint,bigint) to anon;
notify pgrst, 'reload schema';
