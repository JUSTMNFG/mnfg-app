BEGIN;
CREATE TABLE public.mnfg_notifications (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 recipient_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
 actor_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
 notification_type TEXT NOT NULL,
 target_type TEXT NOT NULL,
 target_id UUID,
 target_url TEXT NOT NULL,
 body TEXT,
 metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 read_at TIMESTAMPTZ
);
CREATE INDEX mnfg_notifications_recipient_created_idx ON public.mnfg_notifications(recipient_id,created_at DESC);
CREATE INDEX mnfg_notifications_unread_idx ON public.mnfg_notifications(recipient_id,created_at DESC) WHERE read_at IS NULL;
ALTER TABLE public.mnfg_notifications ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.mnfg_notifications FROM PUBLIC,anon,authenticated;
GRANT ALL ON TABLE public.mnfg_notifications TO service_role;

CREATE OR REPLACE FUNCTION public.mnfg_insert_notification(p_recipient UUID,p_actor UUID,p_type TEXT,p_target_type TEXT,p_target_id UUID,p_target_url TEXT,p_body TEXT DEFAULT NULL,p_metadata JSONB DEFAULT '{}'::jsonb,p_created_at TIMESTAMPTZ DEFAULT NOW())
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF p_recipient IS NULL OR p_actor IS NULL OR p_recipient=p_actor THEN RETURN; END IF;
 INSERT INTO public.mnfg_notifications(recipient_id,actor_id,notification_type,target_type,target_id,target_url,body,metadata,created_at)
 VALUES(p_recipient,p_actor,p_type,p_target_type,p_target_id,p_target_url,p_body,COALESCE(p_metadata,'{}'::jsonb),COALESCE(p_created_at,NOW()));
END;
$$;
REVOKE ALL ON FUNCTION public.mnfg_insert_notification(UUID,UUID,TEXT,TEXT,UUID,TEXT,TEXT,JSONB,TIMESTAMPTZ) FROM PUBLIC,anon,authenticated;

CREATE OR REPLACE FUNCTION public.mnfg_notify_post_like() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE owner_id UUID;
BEGIN
 SELECT user_id INTO owner_id FROM public.mnfg_posts WHERE id=NEW.post_id;
 PERFORM public.mnfg_insert_notification(owner_id,NEW.user_id,'like','post',NEW.post_id,'home.html?post_id='||NEW.post_id::text,'আপনার পোস্টে Like দিয়েছেন',jsonb_build_object('post_id',NEW.post_id));
 RETURN NEW;
END; $$;
CREATE OR REPLACE FUNCTION public.mnfg_notify_post_heart() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE owner_id UUID;
BEGIN
 SELECT user_id INTO owner_id FROM public.mnfg_posts WHERE id=NEW.post_id;
 PERFORM public.mnfg_insert_notification(owner_id,NEW.user_id,'heart','post',NEW.post_id,'home.html?post_id='||NEW.post_id::text,'আপনার পোস্টে Heart দিয়েছেন',jsonb_build_object('post_id',NEW.post_id));
 RETURN NEW;
END; $$;
CREATE OR REPLACE FUNCTION public.mnfg_notify_post_comment() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE owner_id UUID;
BEGIN
 SELECT user_id INTO owner_id FROM public.mnfg_posts WHERE id=NEW.post_id;
 PERFORM public.mnfg_insert_notification(owner_id,NEW.user_id,'comment','post',NEW.post_id,'home.html?post_id='||NEW.post_id::text||'&open_comments=1','আপনার পোস্টে কমেন্ট করেছেন',jsonb_build_object('post_id',NEW.post_id,'comment_id',NEW.id,'comment',LEFT(NEW.content,180)));
 RETURN NEW;
END; $$;
CREATE OR REPLACE FUNCTION public.mnfg_notify_audio_message() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE recipient UUID;
BEGIN
 FOR recipient IN SELECT user_id FROM public.mnfg_conversation_members WHERE conversation_id=NEW.conversation_id AND user_id<>NEW.sender_id LOOP
  PERFORM public.mnfg_insert_notification(recipient,NEW.sender_id,'audio_message','audio_message',NEW.id,'audio.html?conversation_id='||NEW.conversation_id::text||'&message_id='||NEW.id::text,LEFT(NEW.body,180),jsonb_build_object('conversation_id',NEW.conversation_id,'message_id',NEW.id));
 END LOOP;
 RETURN NEW;
END; $$;
CREATE OR REPLACE FUNCTION public.mnfg_notify_voice_message() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE recipient UUID;
BEGIN
 FOR recipient IN SELECT user_id FROM public.mnfg_conversation_members WHERE conversation_id=NEW.conversation_id AND user_id<>NEW.sender_id LOOP
  PERFORM public.mnfg_insert_notification(recipient,NEW.sender_id,'audio_voice','audio_voice',NEW.id,'audio.html?conversation_id='||NEW.conversation_id::text||'&voice_message_id='||NEW.id::text,'আপনার কাছে নতুন Voice Message এসেছে',jsonb_build_object('conversation_id',NEW.conversation_id,'voice_message_id',NEW.id));
 END LOOP;
 RETURN NEW;
END; $$;
CREATE OR REPLACE FUNCTION public.mnfg_notify_audio_call() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 PERFORM public.mnfg_insert_notification(NEW.callee_id,NEW.caller_id,'audio_call','audio_call',NEW.id,'audio.html?conversation_id='||NEW.conversation_id::text||'&call_id='||NEW.id::text,'আপনার কাছে একটি Audio Call এসেছে',jsonb_build_object('conversation_id',NEW.conversation_id,'call_id',NEW.id));
 RETURN NEW;
END; $$;
CREATE OR REPLACE FUNCTION public.mnfg_notify_friend_request() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 PERFORM public.mnfg_insert_notification(NEW.recipient_id,NEW.sender_id,'friend_request','friend_request',NEW.id,'home-contacts.html?request_id='||NEW.id::text,'আপনাকে Friend Request পাঠিয়েছেন',jsonb_build_object('request_id',NEW.id));
 RETURN NEW;
END; $$;

CREATE TRIGGER mnfg_notify_post_like_insert AFTER INSERT ON public.mnfg_post_likes FOR EACH ROW EXECUTE FUNCTION public.mnfg_notify_post_like();
CREATE TRIGGER mnfg_notify_post_heart_insert AFTER INSERT ON public.mnfg_post_hearts FOR EACH ROW EXECUTE FUNCTION public.mnfg_notify_post_heart();
CREATE TRIGGER mnfg_notify_post_comment_insert AFTER INSERT ON public.mnfg_post_comments FOR EACH ROW EXECUTE FUNCTION public.mnfg_notify_post_comment();
CREATE TRIGGER mnfg_notify_audio_message_insert AFTER INSERT ON public.mnfg_messages FOR EACH ROW EXECUTE FUNCTION public.mnfg_notify_audio_message();
CREATE TRIGGER mnfg_notify_voice_message_insert AFTER INSERT ON public.mnfg_voice_messages FOR EACH ROW EXECUTE FUNCTION public.mnfg_notify_voice_message();
CREATE TRIGGER mnfg_notify_audio_call_insert AFTER INSERT ON public.mnfg_calls FOR EACH ROW EXECUTE FUNCTION public.mnfg_notify_audio_call();
CREATE TRIGGER mnfg_notify_friend_request_insert AFTER INSERT ON public.mnfg_friend_requests FOR EACH ROW EXECUTE FUNCTION public.mnfg_notify_friend_request();

WITH unread_audio AS (
 SELECT DISTINCT ON (events.conversation_id,events.recipient_id) events.*
 FROM (
  SELECT m.conversation_id,cm.user_id AS recipient_id,m.sender_id AS actor_id,m.id AS target_id,m.created_at,'audio_message'::text AS notification_type,'audio_message'::text AS target_type,
   'audio.html?conversation_id='||m.conversation_id::text||'&message_id='||m.id::text AS target_url,LEFT(m.body,180) AS body
  FROM public.mnfg_messages m JOIN public.mnfg_conversation_members cm ON cm.conversation_id=m.conversation_id
  WHERE cm.user_id<>m.sender_id AND (cm.last_read_at IS NULL OR m.created_at>cm.last_read_at)
  UNION ALL
  SELECT v.conversation_id,cm.user_id,v.sender_id,v.id,v.created_at,'audio_voice'::text,'audio_voice'::text,
   'audio.html?conversation_id='||v.conversation_id::text||'&voice_message_id='||v.id::text,'আপনার কাছে নতুন Voice Message এসেছে'::text
  FROM public.mnfg_voice_messages v JOIN public.mnfg_conversation_members cm ON cm.conversation_id=v.conversation_id
  WHERE cm.user_id<>v.sender_id AND (cm.last_read_at IS NULL OR v.created_at>cm.last_read_at)
 ) events ORDER BY events.conversation_id,events.recipient_id,events.created_at DESC
)
INSERT INTO public.mnfg_notifications(recipient_id,actor_id,notification_type,target_type,target_id,target_url,body,metadata,created_at)
SELECT recipient_id,actor_id,notification_type,target_type,target_id,target_url,body,jsonb_build_object('conversation_id',conversation_id),created_at FROM unread_audio;

INSERT INTO public.mnfg_notifications(recipient_id,actor_id,notification_type,target_type,target_id,target_url,body,metadata,created_at)
SELECT recipient_id,sender_id,'friend_request','friend_request',id,'home-contacts.html?request_id='||id::text,'আপনাকে Friend Request পাঠিয়েছেন',jsonb_build_object('request_id',id),created_at
FROM public.mnfg_friend_requests;
COMMIT;
CREATE INDEX IF NOT EXISTS mnfg_notifications_actor_id_idx ON public.mnfg_notifications(actor_id);
REVOKE ALL ON FUNCTION public.mnfg_notify_post_like() FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.mnfg_notify_post_heart() FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.mnfg_notify_post_comment() FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.mnfg_notify_audio_message() FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.mnfg_notify_voice_message() FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.mnfg_notify_audio_call() FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.mnfg_notify_friend_request() FROM PUBLIC,anon,authenticated;

CREATE OR REPLACE FUNCTION public.mnfg_notify_friend_request()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 PERFORM public.mnfg_insert_notification(NEW.recipient_id,NEW.sender_id,'friend_request','friend_request',NEW.id,'notifications.html?friend_request_id='||NEW.id::text,'আপনাকে Friend Request পাঠিয়েছেন',jsonb_build_object('request_id',NEW.id));
 RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION public.mnfg_notify_home_friend_request()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 PERFORM public.mnfg_insert_notification(NEW.recipient_id,NEW.sender_id,'home_friend_request','home_friend_request',NEW.id,'notifications.html?home_friend_request_id='||NEW.id::text,'আপনাকে Home Friend Request পাঠিয়েছেন',jsonb_build_object('request_id',NEW.id,'request_scope','home'));
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.mnfg_notify_home_friend_request() FROM PUBLIC,anon,authenticated;
CREATE TRIGGER mnfg_notify_home_friend_request_insert
AFTER INSERT ON public.mnfg_home_friend_requests
FOR EACH ROW EXECUTE FUNCTION public.mnfg_notify_home_friend_request();

UPDATE public.mnfg_notifications
SET target_url='notifications.html?friend_request_id='||target_id::text
WHERE notification_type='friend_request' AND target_id IS NOT NULL;
