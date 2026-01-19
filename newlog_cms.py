import pandas as pd
import logging
from logging.handlers import RotatingFileHandler
import os
import json
from datetime import timedelta
import datetime
import re

class ConfigFile(Exception):
    pass
class MissingFile(Exception):
    pass
class NoChanges(Exception):
    pass


def read_7_columns (input_file):
    # Define the expected number of columns (6 in your case)
    expected_columns = [0, 1, 2, 3, 4, 5, 6]  # Temporary column names
    df_log_file = pd.read_csv(
        input_file,
        header=None,
        names=expected_columns,
        on_bad_lines='skip'  # Skip malformed lines
    )

    # Combine columns 6 into 5 if needed (and drop column 6)
    if 6 in df_log_file.columns:
        # Fill NA values in column 6 with empty string
        df_log_file[6] = df_log_file[6].fillna('')

        # Concatenate columns 5 and 6 (with space separator if both have values)
        df_log_file[5] = df_log_file[5].str.strip() + ' ' + df_log_file[6].str.strip()
        df_log_file[5] = df_log_file[5].str.strip()  # Remove any extra whitespace

        # Drop column 6
        df_log_file = df_log_file.drop(columns=[6])

    # Rename columns to final expected names (0-5)
    df_log_file.columns = range(6)  # Rename to 0,1,2,3,4,5
    return df_log_file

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

def append_previous_file (file_prev_logt,file_new_logt):
    if os.path.isfile(file_prev_logt):
        logger.info (f"Appending previous data to the end")
        with open(file_prev_logt, 'r') as f_prev, open(file_new_logt, 'a') as f_new:
            # Read the old log and write to the end of the new log
            prev_content = f_prev.read()
            f_new.write(prev_content)
    else:
        logger.info (f"Couldn't find previous file {file_prev_logt}")
        
try:
    logger = setup_logger("./newlog_cms2.log")
    config_filen = "./newlog_cms.json"

    if os.path.isfile(config_filen):
        with open(config_filen, 'r') as f:
            config = json.load(f)
            file_log_name = config['files']['file_log_name']
            file_log_prev = config['files']['file_log_prev']
            file_chg_feat = config['files']['file_chg_feat']
            file_prefix_admin = config['files']['file_new_admin']
    else:
        raise ConfigFile ()

    if not os.path.isfile(file_log_name) or not os.path.isfile(file_log_prev) or not os.path.isfile(file_chg_feat):
        raise MissingFile (f"Can't find any of these files, {file_log_name} {file_log_prev} {file_chg_feat} can't continue")
    
    df_log_file= read_7_columns (file_log_name) # pd.read_csv(file_log_name,header=None) 
    df_log_prev= read_7_columns (file_log_prev) # pd.read_csv(file_log_prev,header=None) #Leer también el log previo mas reciente
    df_log_file = pd.concat([df_log_prev,df_log_file],ignore_index=True)

    # Check if the file is empty
    if os.path.getsize(file_chg_feat) == 0:
        logger.info (f"File {file_chg_feat} has no data, result will be a copy of original CMS log")
        df_chg_feat=pd.DataFrame()
    else:
        df_chg_feat=pd.read_csv(file_chg_feat,header=None)

    if os.path.isfile(file_chg_feat + '.bak'):
        logger.info ("Reading features from bak file as well")
        df_bak_feat = pd.read_csv(file_chg_feat + '.bak',header=None)
        df_chg_feat = pd.concat ([df_bak_feat,df_chg_feat],ignore_index=True)        
    else:
        logger.info ("Can't find bak features file, we will use current file only")

    df_log_file = df_log_file[df_log_file[0].str.contains('att31dc53cccms')] # remove rows with not a valid expected format
    df_log_file = df_log_file.assign(pos=df_log_file[0].str.find('att31dc53cccms') - 1) #we user server name as separator
    df_log_file['sdate'] = df_log_file.apply(lambda x: x[0][:x['pos']],axis=1)
    df_log_file['date'] = pd.to_datetime(df_log_file['sdate'], format='%a %b %d %H:%M:%S %Y')
 
    logger.info (f"Data frame admin log size {df_log_file.shape}")

    date_forlog = datetime.datetime.now()
    date_forlog_str = date_forlog.strftime("%d%m%Y.log")
    file_new_admin = file_prefix_admin + date_forlog_str
    date_forlog = date_forlog - timedelta (days=1) #Look for previous log 
    date_forlog_str = date_forlog.strftime("%d%m%Y.log")
    file_prev_admin = file_prefix_admin + date_forlog_str

    if os.path.isfile(file_prev_admin): #find latest event from preiovus file
        logger.info (f"Reading previous admin log")
        with open(file_prev_admin, 'r') as f:  #Read the last line from previous file
            lines = f.readlines()
            first_line = lines[0]
            logger.info (f"first line: {first_line}")

        #if 'att31dc53cccms' in last_line: #We validate if line has a valid date, it could be and empty file with only "No Changes"
        #    init_log_str = last_line[:last_line.find('att31dc53cccms') - 1].strip()    
        if '|' in first_line: #We validate if line has a valid date, it could be and empty file with only "No Changes"
            init_log_str = first_line[:first_line.find('|')].strip()   

            init_log_date = pd.to_datetime(init_log_str, format='%Y-%m-%d %H:%M:%S')
            init_log_date = init_log_date + timedelta(seconds=1)
            logger.info (f"Revision for latest changes will consider {init_log_date} as initial time, size {df_log_file.shape}" )
            df_log_file = df_log_file[df_log_file['date'] >= init_log_date]  #Get just new lines after last iteraction 
            logger.info (f"After filtering date, size {df_log_file.shape}" )

    if len(df_log_file) == 0 or len(df_chg_feat) == 0:
        append_previous_file (file_prev_admin,file_new_admin)
        raise NoChanges

    df_chg_feat = df_chg_feat[df_chg_feat[2].str.strip()!='empty_changes'] #Remove iteraction with no changes
    logger.info (f"Data frame containing changes size {df_chg_feat.shape}")

    #df_perm = df_log_file[(df_log_file[2].astype(str).str.contains('Feature') & df_log_file[4].astype(str).str.contains('Modify'))].copy()
    df_perm = df_log_file[(df_log_file[2].astype(str).str.contains('User Permissions: User Data') | 
                           df_log_file[2].astype(str).str.contains('User Permissions: Feature Access'))].copy()
 
    # Function to extract the "id=" value
    def extract_id(row):
        match = re.search(r'user=(.*)$', str(row[1]))  # Adjust column index if needed
        if match:
            return match.group(1)
        else:
            return None

    # Apply the extraction function to create the 'feature_id' column
    df_log_file['ejecutor_id'] = "Usuario Ejecutor " + df_log_file.apply(extract_id, axis=1)

    logger.info (f"admin log file has {df_perm.shape} events where feature was modified")

    df_chg_feat['from'] = pd.to_datetime(df_chg_feat[0].str.strip(), format='%a %b %d %H:%M:%S %Y')
    df_chg_feat['to'] = pd.to_datetime(df_chg_feat[1].str.strip(), format='%a %b %d %H:%M:%S %Y')
    
    df_chg_feat = df_chg_feat.sort_values(by='to').reset_index(drop=True) #order by date
    initial_date = df_log_file.iloc[0]['date']    
    df_chg_feat = df_chg_feat[df_chg_feat['to'] >= initial_date]  #All changes no matter filter date 24/03/25 
    logger.info (f"New enhanced logtranslator file will consider {initial_date} as starting point and {df_chg_feat.shape} events")

    if len(df_chg_feat) > 0 : #If we still have changes after validatin initial date
        logger.info (f"We have changes so we will merge files")

        df_chg_feat = df_chg_feat.set_index('to')
        df_chg_feat[0] = df_chg_feat[1]
        df_chg_feat[1] = 'Features Update'

        #df_with_ejecutor = df_log_file[(df_log_file[2].astype(str).str.contains('Feature') & df_log_file[4].astype(str).str.contains('Modify'))].copy()
        df_with_ejecutor = df_log_file[(df_log_file[2].astype(str).str.contains('User Permissions: User Data') | 
                           df_log_file[2].astype(str).str.contains('User Permissions: Feature Access'))].copy()

        df_log_file = df_log_file.set_index('date')
        df_with_ejecutor = df_with_ejecutor.set_index('date')

        #merged_df = pd.concat([df_chg_feat, df_log_file], axis=0)
        merged_df = pd.concat([df_chg_feat, df_with_ejecutor], axis=0)
        merged_df['userid'] = merged_df[2]  # Assuming userid is in column 2
        merged_df = merged_df.sort_index()
        merged_df['ejecutor_id'] = merged_df['ejecutor_id'].ffill() #This fills up empty ejecutor forwards
        merged_df['ejecutor_id'] = merged_df['ejecutor_id'].bfill() #This fills up empty ejecutor backwards
        merged_df = merged_df[(merged_df[1].astype(str).str.contains('Features Update'))].copy()

        df_last = merged_df.sort_index(ascending=False)   #.drop_duplicates(
            #subset=['ejecutor_id', 'userid'], 
            #keep='last'
        #)

        df_to_export = df_last.copy() #Customer is requesting to change output format to YYYY-MM-DD , so we build a final df
        df_to_export[0] = pd.to_datetime(df_to_export[0], errors='coerce') 
        logger.info(df_to_export.dtypes)
 
        df_to_export[0] = df_to_export[0].dt.strftime('%Y-%m-%d %H:%M:%S').fillna('')

        df_to_export.to_csv(file_new_admin, index=False, header=False,columns=[0,'ejecutor_id',2,3,4],sep='|'
        )

        append_previous_file (file_prev_admin,file_new_admin)
    else:
        logger.info (f"No changes to report, it will be just a copy of log file")
        #df_log_file = df_log_file.set_index('date')
        #merged_df = df_log_file.copy(deep=True)
        append_previous_file (file_prev_admin,file_new_admin)
    
    #merged_df.to_csv(file_new_admin, index=False, header=False,columns=[0,1,2,3,4,5])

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

