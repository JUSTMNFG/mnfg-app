BEGIN;

-- Hearts are stored independently from Likes. The composite primary key
-- guarantees one Heart per user per post, including concurrent requests.
CREATE TABLE public.mnfg_post_hearts (
    post_id UUID NOT NULL REFERENCES public.mnfg_posts(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT mnfg_post_hearts_post_user_pk PRIMARY KEY (post_id, user_id)
);

CREATE INDEX mnfg_post_hearts_user_idx
    ON public.mnfg_post_hearts (user_id, post_id);

ALTER TABLE public.mnfg_post_hearts ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.mnfg_post_hearts
    FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.mnfg_post_hearts TO service_role;

COMMIT;
