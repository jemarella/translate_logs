export LD_LIBRARY_PATH=/opt/IBM/Informix/lib/esql:/opt/IBM/Informix/lib/cli:$LD_
LIBRARY_PATH
export INFORMIXDIR=/opt/IBM/Informix
scl enable rh-python38 -- python /home/admin/newlog_cmsdb.py
