BEGIN;

CREATE TABLE public.mnfg_posts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL
        REFERENCES auth.users(id)
        ON DELETE CASCADE,

    content TEXT NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT mnfg_posts_content_length_check
        CHECK (
            char_length(btrim(content)) BETWEEN 1 AND 5000
        )
);

-- Home Feed: newest posts first
CREATE INDEX mnfg_posts_feed_idx
    ON public.mnfg_posts (created_at DESC, id DESC);

-- Find a user's own posts
CREATE INDEX mnfg_posts_user_created_idx
    ON public.mnfg_posts (user_id, created_at DESC);

-- Protect the table from direct public access
ALTER TABLE public.mnfg_posts
    ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.mnfg_posts
    FROM PUBLIC, anon, authenticated;

GRANT ALL ON TABLE public.mnfg_posts
    TO service_role;

COMMIT;
