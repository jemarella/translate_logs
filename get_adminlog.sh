#!/bin/bash
#set -x

idate=`date +"%d-%m-%Y"`
ihost="100.116.122.151"
iuser=logtranslator
ipass="Avaya123#newlog@1211"
ifile="/cms/db/log/admin_chg.l.01"
ifile2="/cms/db/log/admin_chg.log"
ilog="/home/admin/get_adminlog.log"
itmplog="/home/admin/get_adminlog.tpm"

echo "Getting admin files from CMS on $idate">>$ilog
sshpass -p ${ipass} sftp ${iuser}@${ihost} << EOF > $ilog 2>&1
get ${ifile}
get ${ifile2}
quit
EOF

tail -n 1000 $ilog > $itmplog
mv  $itmplog $ilog
exit 0
