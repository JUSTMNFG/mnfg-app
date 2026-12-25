CREATE TABLE public.mnfg_home_friend_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sender_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    recipient_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    pair_low uuid GENERATED ALWAYS AS (LEAST(sender_id, recipient_id)) STORED,
    pair_high uuid GENERATED ALWAYS AS (GREATEST(sender_id, recipient_id)) STORED,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT mnfg_home_friend_requests_not_self CHECK (sender_id <> recipient_id),
    CONSTRAINT mnfg_home_friend_requests_unique_pair UNIQUE (pair_low, pair_high)
);

CREATE INDEX mnfg_home_friend_requests_recipient_created_idx
    ON public.mnfg_home_friend_requests (recipient_id, created_at DESC);

CREATE TABLE public.mnfg_home_friendships (
    pair_low uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    pair_high uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT mnfg_home_friendships_pair_pk PRIMARY KEY (pair_low, pair_high),
    CONSTRAINT mnfg_home_friendships_canonical_pair CHECK (pair_low < pair_high)
);

CREATE INDEX mnfg_home_friendships_pair_high_idx
    ON public.mnfg_home_friendships (pair_high, pair_low);

CREATE TABLE public.mnfg_home_friend_request_rejections (
    sender_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    recipient_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    rejected_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (sender_id, recipient_id),
    CONSTRAINT mnfg_home_friend_request_rejections_not_self CHECK (sender_id <> recipient_id)
);

ALTER TABLE public.mnfg_home_friend_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mnfg_home_friendships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mnfg_home_friend_request_rejections ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.mnfg_home_friend_requests FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.mnfg_home_friendships FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.mnfg_home_friend_request_rejections FROM PUBLIC, anon, authenticated, service_role;
