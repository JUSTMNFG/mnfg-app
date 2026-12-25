CREATE TABLE public.mnfg_friend_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sender_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    recipient_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    pair_low uuid GENERATED ALWAYS AS (LEAST(sender_id, recipient_id)) STORED,
    pair_high uuid GENERATED ALWAYS AS (GREATEST(sender_id, recipient_id)) STORED,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT mnfg_friend_requests_not_self CHECK (sender_id <> recipient_id),
    CONSTRAINT mnfg_friend_requests_unique_pair UNIQUE (pair_low, pair_high)
);

CREATE INDEX mnfg_friend_requests_recipient_created_idx
    ON public.mnfg_friend_requests (recipient_id, created_at DESC);

CREATE TABLE public.mnfg_friendships (
    pair_low uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    pair_high uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT mnfg_friendships_pair_pk PRIMARY KEY (pair_low, pair_high),
    CONSTRAINT mnfg_friendships_canonical_pair CHECK (pair_low < pair_high)
);

CREATE INDEX mnfg_friendships_pair_high_idx
    ON public.mnfg_friendships (pair_high, pair_low);

ALTER TABLE public.mnfg_friend_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mnfg_friendships ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.mnfg_friend_requests FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.mnfg_friendships FROM PUBLIC, anon, authenticated, service_role;
