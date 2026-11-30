#!/bin/sh
# certbot runs this after renewing a certificate; restart so the new
# smittn.com certificate is loaded.
case " $RENEWED_DOMAINS " in
  *smittn.com*) systemctl try-restart its-a-you-chrome.service ;;
esac
