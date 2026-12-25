CREATE TABLE public.mnfg_friend_request_rejections (
    sender_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    recipient_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    rejected_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (sender_id, recipient_id),
    CONSTRAINT mnfg_friend_request_rejections_not_self CHECK (sender_id <> recipient_id)
);

ALTER TABLE public.mnfg_friend_request_rejections ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.mnfg_friend_request_rejections FROM PUBLIC, anon, authenticated, service_role;
