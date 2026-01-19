#!/bin/bash
#set -x

date_proc=$(date -d yesterday +%d%m%Y) #the process runs at 00:05 this is why we use yesterdy, truth is we are saving log processed at 23:50 yesterday
audit_proc="LOG_${date_proc}.log"
admin_proc="ChgUser${date_proc}.log"
quantSec="Sessions_${date_proc}.log"
quantSMAud="SM_Auditlog_${date_proc}.log"
quantAud2="SM_Auditlog2_${date_proc}.log"
cms_db_proc="newlog_cms.dat"
idate=`date -d yesterday +"%d-%m-%Y"`
ihost="ftp.glb.avayacloud.com"
iport=50032
iuser=m24518
ipass="FuzWpp22%"
idircms="/logsavaya/CMS"
idircmgr="/ACM"
idirsmgr="/SMGR"
idirafter_cms="after_sent/CMS/"
idirafter_cmgr="after_sent/CM/"
idirafter_smgr="after_sent/SMGR/"
ilog="/home/admin/put_LTlogs.log"
itmplog="/home/admin/put_LTlogs.tpm"
error_log="/home/admin/LTlogs_error_${date_proc}.log"

echo "Sending LogTranslator files from backup server on $idate">$ilog
sshpass -p ${ipass} sftp -P ${iport} ${iuser}@${ihost} << EOF >> $ilog 2>&1
mput ${admin_proc} ${idircms}
mput ${audit_proc} ${idircmgr}
mput ${quantSec} ${idirsmgr}
mput ${quantSMAud} ${idirsmgr}
mput ${quantAud2} ${idirsmgr}
quit
EOF

date_yest=$(date -d "2 days ago" +%d%m%Y)
audit_file="LOG_${date_yest}.log"
admin_file="ChgUser${date_yest}.log"
quantSec_yest="Sessions_${date_yest}.log"
quantSMAud_yest="SM_Auditlog_${date_yest}.log"
quantAud2_yest="SM_Auditlog2_${date_yest}.log"

if [ -f "${admin_file}" ]; then
    mv ${admin_file} ${idirafter_cms}
    # Verificar si el movimiento fue exitoso
    if [ $? -eq 0 ]; then
      echo "File ${admin_file} correctly sent to $idirafter_cms">>$ilog
    else
      echo "Error when moving ${admin_file} file to $idirafter_cms">>$ilog
    fi
else
    echo "Error: File ${admin_file} does not exist" >> "$ilog"
fi

if [ -f "${audit_file}" ]; then
    mv ${audit_file} ${idirafter_cmgr}
    # Verificar si el movimiento fue exitoso
    if [ $? -eq 0 ]; then
      echo "File ${audit_file} correctly sent to $idirafter_cmgr">>$ilog
    else
      echo "Error when moving ${audit_file} file to $idirafter_cmgr">>$ilog
    fi
else
    echo "Error: File ${audit_file} does not exist" >> "$ilog"
fi

if [ -f "${quantSec_yest}" ]; then
    mv ${quantSec_yest} ${idirafter_smgr}
    # Verificar si el movimiento fue exitoso
    if [ $? -eq 0 ]; then
      echo "File ${quantSec_yest} correctly sent to $idirafter_smgr">>$ilog
    else
      echo "Error when moving ${quantSec_yest} file to $idirafter_smgr">>$ilog
    fi
else
    echo "Error: File ${quantSec_yest} does not exist" >> "$ilog"
fi

if [ -f "${quantSMAud_yest}" ]; then
    mv ${quantSMAud_yest} ${idirafter_smgr}
    # Verificar si el movimiento fue exitoso
    if [ $? -eq 0 ]; then
      echo "File ${quantSMAud_yest} correctly sent to $idirafter_smgr">>$ilog
    else
      echo "Error when moving ${quantSMAud_yest} file to $idirafter_smgr">>$ilog
    fi
else
    echo "Error: File ${quantSMAud_yest} does not exist" >> "$ilog"
fi

if [ -f "${quantAud2_yest}" ]; then
    mv ${quantAud2_yest} ${idirafter_smgr}
    # Verificar si el movimiento fue exitoso
    if [ $? -eq 0 ]; then
      echo "File ${quantAud2_yest} correctly sent to $idirafter_smgr">>$ilog
    else
      echo "Error when moving ${quantAud2_yest} file to $idirafter_smgr">>$ilog
    fi
else
    echo "Error: File ${quantAud2_yest} does not exist" >> "$ilog"
fi



tail -n 1000 $ilog > $itmplog
mv  $itmplog $ilog

# Check if 'error' (case-insensitive) exists in $ilog
if grep -qi "error" "$ilog"; then
    # If errors found, create error_log with matching lines
    grep -i "error" "$ilog" > "$error_log"
    echo "Errors detected. Details logged in: $error_log" >> "$ilog"
else
    # No errors found, ensure error_log does not exist (even empty)
    [ -f "$error_log" ] && rm -f "$error_log"
    echo "No errors detected." >> "$ilog"
fi

exit 0

