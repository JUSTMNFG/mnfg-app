BEGIN;

CREATE TABLE public.mnfg_post_likes (
    post_id UUID NOT NULL REFERENCES public.mnfg_posts(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT mnfg_post_likes_post_user_pk PRIMARY KEY (post_id, user_id)
);

CREATE INDEX mnfg_post_likes_user_idx
    ON public.mnfg_post_likes (user_id, post_id);

CREATE TABLE public.mnfg_post_comments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    post_id UUID NOT NULL REFERENCES public.mnfg_posts(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT mnfg_post_comments_content_not_blank
        CHECK (char_length(btrim(content)) > 0)
);

CREATE INDEX mnfg_post_comments_post_created_idx
    ON public.mnfg_post_comments (post_id, created_at ASC, id ASC);

CREATE INDEX mnfg_post_comments_user_idx
    ON public.mnfg_post_comments (user_id, post_id);

ALTER TABLE public.mnfg_post_likes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mnfg_post_comments ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.mnfg_post_likes
    FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.mnfg_post_comments
    FROM PUBLIC, anon, authenticated;

GRANT ALL ON TABLE public.mnfg_post_likes TO service_role;
GRANT ALL ON TABLE public.mnfg_post_comments TO service_role;

COMMIT;
