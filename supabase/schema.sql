-- Fondasi database Supabase untuk Sistem Informasi Perumahan Puri Anggrek
-- Jalankan di Supabase > SQL Editor setelah meninjau kebijakan akses.
-- RLS diaktifkan. Jangan menonaktifkan RLS untuk tabel yang berisi data warga.

create extension if not exists pgcrypto;

create type public.user_role as enum ('admin', 'operator', 'warga');
create type public.complaint_status as enum ('baru', 'diproses', 'selesai');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  role public.user_role not null default 'warga',
  house_code text,
  created_at timestamptz not null default now()
);

create table public.households (
  id uuid primary key default gen_random_uuid(),
  house_code text not null unique,
  head_name text not null,
  occupancy_status text not null default 'tetap'
    check (occupancy_status in ('tetap','kontrak','kos')),
  created_at timestamptz not null default now()
);

create table public.residents (
  id uuid primary key default gen_random_uuid(),
  household_id uuid not null references public.households(id) on delete cascade,
  full_name text not null,
  family_relation text,
  birth_date date,
  -- NIK/No. KK sebaiknya tidak dimasukkan sampai kontrol akses dan kebutuhan
  -- pemrosesan data pribadi disetujui pengurus dan diuji secara menyeluruh.
  created_at timestamptz not null default now()
);

create table public.complaints (
  id uuid primary key default gen_random_uuid(),
  reporter_id uuid not null references public.profiles(id),
  category text not null,
  title text not null,
  details text not null,
  location_text text,
  photo_path text,
  status public.complaint_status not null default 'baru',
  admin_response text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.feedback (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid references public.profiles(id),
  is_anonymous boolean not null default false,
  topic text not null,
  details text not null,
  created_at timestamptz not null default now()
);

create table public.announcements (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  body text not null,
  is_published boolean not null default false,
  published_at timestamptz,
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

create table public.dues_periods (
  id uuid primary key default gen_random_uuid(),
  period_label text not null,
  amount_idr integer not null check (amount_idr >= 0),
  notes text,
  created_at timestamptz not null default now()
);

create table public.dues_payments (
  id uuid primary key default gen_random_uuid(),
  household_id uuid not null references public.households(id),
  period_id uuid not null references public.dues_periods(id),
  status text not null default 'belum_lunas'
    check (status in ('lunas','belum_lunas')),
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  unique(household_id, period_id)
);

create index complaints_reporter_idx on public.complaints(reporter_id);
create index complaints_status_idx on public.complaints(status);
create index residents_household_idx on public.residents(household_id);
create index dues_household_idx on public.dues_payments(household_id);

-- Helper: role akun aktif. Fungsi SECURITY DEFINER menghindari policy recursion.
create or replace function public.current_user_role()
returns public.user_role
language sql stable security definer
set search_path = public
as $$
  select role from public.profiles where id = auth.uid()
$$;

create or replace function public.is_staff()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select coalesce(public.current_user_role() in ('admin','operator'), false)
$$;

alter table public.profiles enable row level security;
alter table public.households enable row level security;
alter table public.residents enable row level security;
alter table public.complaints enable row level security;
alter table public.feedback enable row level security;
alter table public.announcements enable row level security;
alter table public.dues_periods enable row level security;
alter table public.dues_payments enable row level security;

-- Profil: warga hanya dapat melihat/mengubah profil sendiri; petugas dapat melihat.
create policy "profile own or staff read" on public.profiles
for select to authenticated
using (id = auth.uid() or public.is_staff());
create policy "profile own update" on public.profiles
for update to authenticated
using (id = auth.uid())
with check (id = auth.uid() and role = (select p.role from public.profiles p where p.id = auth.uid()));

-- Data keluarga: hanya admin/operator. Warga tidak dapat melihat direktori kependudukan.
create policy "households staff only" on public.households
for all to authenticated
using (public.is_staff()) with check (public.is_staff());
create policy "residents staff only" on public.residents
for all to authenticated
using (public.is_staff()) with check (public.is_staff());

-- Pengaduan: warga membuat dan melihat miliknya; staf mengelola semua.
create policy "complaints read own or staff" on public.complaints
for select to authenticated
using (reporter_id = auth.uid() or public.is_staff());
create policy "complaints insert own" on public.complaints
for insert to authenticated
with check (reporter_id = auth.uid());
create policy "complaints staff update" on public.complaints
for update to authenticated
using (public.is_staff()) with check (public.is_staff());

-- Masukan: warga mengirim, staf membaca semua. Pengiriman anonim tetap tercatat
-- dengan sender_id untuk audit internal; jangan tampilkan identitas ke publik.
create policy "feedback insert authenticated" on public.feedback
for insert to authenticated
with check (sender_id = auth.uid() or (is_anonymous and sender_id is null));
create policy "feedback staff read" on public.feedback
for select to authenticated
using (public.is_staff());

-- Pengumuman terbit dapat dibaca semua pengguna login; staf mengelola.
create policy "announcements published read" on public.announcements
for select to authenticated
using (is_published or public.is_staff());
create policy "announcements staff manage" on public.announcements
for all to authenticated
using (public.is_staff()) with check (public.is_staff());

-- Informasi periode iuran dapat dibaca warga login; hanya staf mengelola.
create policy "dues periods read" on public.dues_periods
for select to authenticated using (true);
create policy "dues periods staff manage" on public.dues_periods
for all to authenticated
using (public.is_staff()) with check (public.is_staff());

-- Detail pembayaran hanya staf. Akses warga per rumah perlu ditambahkan setelah
-- relasi akun-ke-rumah diverifikasi dan diuji, jangan dibuka secara umum.
create policy "dues payments staff only" on public.dues_payments
for all to authenticated
using (public.is_staff()) with check (public.is_staff());

-- Catatan penting:
-- 1) Jangan pernah menaruh service_role key di browser.
-- 2) Buat akun pertama lewat Supabase Auth, lalu tetapkan role admin secara
--    manual oleh pemilik proyek melalui SQL Editor.
-- 3) Tambahkan Storage bucket privat untuk foto aduan dengan policy terbatas.
-- 4) Uji semua policy menggunakan akun admin, operator, dan warga sebelum live.
