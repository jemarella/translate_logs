import pandas as pd
import logging
from logging.handlers import RotatingFileHandler
import difflib
import os
import json
import shutil
from datetime import timedelta
import datetime
import csv

class ConfigFile(Exception):
    pass
class MissingFile(Exception):
    pass
class NoChanges(Exception):
    pass

def setup_logger(log_file):
    """Sets up a logger with a file handler and a rotating file handler.

    Args:
        log_file: The path to the log file.
    """

    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)

    # Create a formatter
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

    # Create a file handler
    file_handler = logging.FileHandler(log_file, mode='a')
    file_handler.setFormatter(formatter)

    # Create a rotating file handler
    rotating_file_handler = RotatingFileHandler(log_file, maxBytes=3 * 1024 * 1024, backupCount=5,mode='a')
    rotating_file_handler.setFormatter(formatter)

    # Add handlers to the logger
    #logger.addHandler(file_handler)  We prefer rotating format
    logger.addHandler(rotating_file_handler)

    return logger

def read_file_to_df (col_names,file_name):
    with open(file_name,'r') as f_in:
        reader = csv.reader(f_in)
        rows = []
        for row in reader:
            row_dict = dict(zip(col_names, row)) 
            rows.append(row_dict)         
    
    return pd.DataFrame(rows)

try:
    logger = setup_logger("./newlog_cms2.log")
    config_filen = "./newlog_cms.json"

    if os.path.isfile(config_filen):
        with open(config_filen, 'r') as f:
            config = json.load(f)
            file_log_name = config['files']['file_log_name']
            file_log_prev = config['files']['file_log_prev']
            file_chg_feat = config['files']['file_chg_feat']
            file_new_admin = config['files']['file_new_admin']
    else:
        raise ConfigFile ()

    if not os.path.isfile(file_log_name) or not os.path.isfile(file_log_prev) or not os.path.isfile(file_chg_feat):
        raise MissingFile (f"Can't find any of these files, {file_log_name} {file_log_prev} {file_chg_feat} can't continue")
    
    df_log_file=pd.read_csv(file_log_name,header=None) 
    df_log_prev=pd.read_csv(file_log_prev,header=None) #Leer también el log previo mas reciente
    df_log_file = pd.concat([df_log_prev,df_log_file],ignore_index=True)
    df_chg_feat=pd.read_csv(file_chg_feat,header=None)

    if os.path.isfile(file_chg_feat + '.bak'):
        logger.info ("Reading features from bak file as well")
        df_bak_feat = pd.read_csv(file_chg_feat + '.bak',header=None)
        df_chg_feat = pd.concat ([df_bak_feat,df_chg_feat],ignore_index=True)        
    else:
        logger.info ("Can't find bak features file, we will use current file only")

    file_log_tmp = file_log_name + '.tmp' 

    df_chg_feat = df_chg_feat[df_chg_feat[2].str.strip()!='empty_changes'] #Remove iteraction with no changes
    logger.info (f"Data frame containing changes size {df_chg_feat.shape}")

    df_log_file = df_log_file[df_log_file[0].str.contains('att31dc53cccms')] # remove rows with not a valid expected format
    df_log_file = df_log_file.assign(pos=df_log_file[0].str.find('att31dc53cccms') - 1) #we user server name as separator
    df_log_file['sdate'] = df_log_file.apply(lambda x: x[0][:x['pos']],axis=1)
    df_log_file['from'] = pd.to_datetime(df_log_file['sdate'], format='%a %b %d %H:%M:%S %Y')
 
    logger.info (f"Data frame admin log size {df_log_file.shape}")

    if not os.path.isfile(file_log_tmp): #We create first copy, next time we will compare.
        logger.info (f"Creating first copy for next iteraction")
        shutil.copy(file_log_name, file_log_tmp)
    else: 
        logger.info (f"Reading previous admin log file with enhanced logtranslator format")
        with open(file_log_tmp, 'r') as f:  #Read the last line from previous file
            lines = f.readlines()
            last_line = lines[-1]
        init_log_str = last_line[:last_line.find('att31dc53cccms') - 1].strip()    
        init_log_date = pd.to_datetime(init_log_str, format='%a %b %d %H:%M:%S %Y')
        init_log_date = init_log_date + timedelta(seconds=1)
        df_log_file = df_log_file[df_log_file['from'] > init_log_date]  #Get just new lines after last iteraction 
        logger.info (f"Revision for latest changes will consider {init_log_date} as initial time, size {df_log_file.shape}" )

    date_forlog = datetime.datetime.now()
    date_forlog_str = date_forlog.strftime("_%m_%d_%Y.log")
    file_new_admin = file_new_admin + date_forlog_str

    if len(df_log_file) == 0:
        with open (file_new_admin,'a') as f_out:
            f_out.write(f"No changes")
            f_out.close
        raise NoChanges

    df_perm = df_log_file[(df_log_file[2].astype(str).str.contains('Feature') & df_log_file[4].astype(str).str.contains('Modify'))]

    logger.info (f"admin log file has {df_perm.shape} events where feature was modified")

    df_chg_feat['from'] = pd.to_datetime(df_chg_feat[0].str.strip(), format='%a %b %d %H:%M:%S %Y')
    df_chg_feat['to'] = pd.to_datetime(df_chg_feat[1].str.strip(), format='%a %b %d %H:%M:%S %Y')
    
    df_chg_feat = df_chg_feat.sort_values(by='from').reset_index(drop=True) #order by date
    initial_date = df_log_file.iloc[0]['from']    
    df_chg_feat = df_chg_feat[df_chg_feat['from'] >= initial_date]

    last_from = pd.to_datetime('01/01/1900', format='%d/%m/%Y')

    new_file_df = pd.DataFrame()
    first_rows = True

    logger.info (f"New enhanced logtranslator file will consider {initial_date} as starting point and {df_chg_feat.shape} events")

    print (df_chg_feat)
    print (df_log_file)

    df_chg_feat = df_chg_feat.set_index('to')
    df_chg_feat[0] = df_chg_feat[1]
    df_chg_feat[1] = 'Features Update'

    #df_chg_feat = df_chg_feat.drop (columns=[3])

    df_log_file = df_log_file.set_index('from')
    merged_df = pd.concat([df_chg_feat, df_log_file], axis=0)
    merged_df = merged_df.sort_index() 

    print (merged_df.columns)

    merged_df.to_csv(file_new_admin, index=False, header=False,columns=[0,1,2,3,4,5])

    with open (file_new_admin,'a') as f_out:
        
        for i in range(len(df_chg_feat)):
            current_row = df_chg_feat.iloc[i]
            #next_row = df_chg_feat.iloc[i + 1]

            current_time = current_row['from']
            next_time = current_row['to']

            if current_time != last_from: 
                filter_df = df_perm[df_perm['date'].between(current_time,next_time)]       
                if len (filter_df) > 0 :
                    #df_current = pd.concat([df_current, df_missing], ignore_index=True)
                    #new_file_df = pd.concat (df_log_file[df_log_file['date']< next_time],ignore_index=True)
                    if first_rows:
                        new_file_df = df_log_file[df_log_file['date'] <= next_time ]
                        keep_time = next_time
                        new_file_df = new_file_df.drop(['pos','sdate','date'], axis=1)
                        new_file_df.to_csv(file_new_admin, index=False, header=False)
                        first_rows = False
                    else:    
                        new_file_df = df_log_file[(df_log_file['date'] > keep_time) & (df_log_file['date'] <= next_time) ]
                        new_file_df = new_file_df.drop(['pos','sdate','date'], axis=1)
                        new_file_df.to_csv(file_new_admin,index=False, mode='a', header=False)


                f_out.write(f"{current_row[1]} {current_row[2]} \n") 
                f_out.flush()

            last_from = current_time
            last_to = next_time
        f_out.close()

    if len(df_chg_feat) > 0:
        new_file_df = df_log_file[df_log_file['date'] > next_time]
    else:
        new_file_df = df_log_file

    new_file_df = new_file_df.drop(['pos','sdate','date'], axis=1)
    new_file_df.to_csv(file_new_admin,index=False, mode='a', header=False)


except ConfigFile as e:
    logger.error ("Can't continue without config file, create Config File or --Contact Support")

except MissingFile as e:
    logger.info (e)

except NoChanges as e:
    logger.info ("Ending gracefully, no changes to report")

except Exception as e:
    logger.error(f"{e} --Contact Support",exc_info=True)
    
finally:
    logger.info (f"Iteraction ended")
    handlers = logger.handlers[:] 
    for handler in handlers:
        logger.removeHandler(handler)
        handler.close() 

