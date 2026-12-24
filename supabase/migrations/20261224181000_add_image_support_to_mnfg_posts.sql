BEGIN;

-- Existing text-only posts remain valid. New posts may contain text, an image,
-- or both.
ALTER TABLE public.mnfg_posts
    ALTER COLUMN content DROP NOT NULL;

ALTER TABLE public.mnfg_posts
    ADD COLUMN image_path TEXT NULL;

ALTER TABLE public.mnfg_posts
    DROP CONSTRAINT IF EXISTS mnfg_posts_content_length_check;

ALTER TABLE public.mnfg_posts
    ADD CONSTRAINT mnfg_posts_content_or_image_check
    CHECK (
        (content IS NULL OR char_length(btrim(content)) <= 5000)
        AND (
            NULLIF(btrim(content), '') IS NOT NULL
            OR image_path IS NOT NULL
        )
    );

COMMIT;
