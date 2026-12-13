INSERT INTO organizations (slug, name)
VALUES ('default', 'PurplePanther')
ON CONFLICT (slug) DO NOTHING;
