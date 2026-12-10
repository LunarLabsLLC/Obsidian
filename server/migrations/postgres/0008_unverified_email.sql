DROP INDEX accounts_by_email;

UPDATE accounts SET email = NULL
WHERE email LIKE '%<%'
   OR email LIKE '%>%'
   OR email LIKE '%(%'
   OR email LIKE '%)%'
   OR email LIKE '%[%'
   OR email LIKE '%]%'
   OR email LIKE '%,%'
   OR email LIKE '%;%'
   OR email LIKE '%:%'
   OR email LIKE '%"%'
   OR email LIKE '%\%' ESCAPE '!';
