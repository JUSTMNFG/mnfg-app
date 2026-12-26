BEGIN;

CREATE TABLE IF NOT EXISTS public.mnfg_push_subscriptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    endpoint TEXT NOT NULL UNIQUE,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS mnfg_push_subscriptions_user_id_idx
    ON public.mnfg_push_subscriptions(user_id);

ALTER TABLE public.mnfg_push_subscriptions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.mnfg_push_subscriptions FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.mnfg_push_subscriptions TO service_role;

COMMIT;
