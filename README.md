# Joomla Plugin IP Blacklist

Plugin système pour Joomla 4.2+, 5 et 6 qui détecte les tentatives d'intrusion
et collecte les adresses IP des scanners dans un fichier `.txt`
(une IP par ligne, sans doublon).

## Détection
- URL suspectes (`wp-content`, `.env`, `.git/`, `cache.php`, etc.), liste modifiable
- User-Agent d'outils de scan (zgrab, masscan, nikto, sqlmap, nuclei…)
- Rafales de 404 (5 en 10 minutes par défaut)

## Fonctionnement
- Analyse après l'envoi de la réponse : aucun ralentissement pour le visiteur
- Fichier de sortie : `blacklist-ip.txt` dans le dossier des logs de Joomla
  (ou chemin personnalisé)
- Journal détaillé optionnel : date, IP, raison, URL
- Liste blanche (IP et plages CIDR) ; réseaux privés jamais bannis
- Blocage 403 côté PHP optionnel (désactivé par défaut)

## Installation
Télécharger `plg_system_ipblacklist.zip` dans les Releases, puis
Système → Installer → Extensions, et activer le plugin.

## Licence
GNU GPL v2 ou ultérieure.
